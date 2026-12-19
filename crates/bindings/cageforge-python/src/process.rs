// SPDX-License-Identifier: Apache-2.0

//! Process operations and stream ownership while the interpreter is detached.

use super::*;

#[gen_stub_pymethods]
#[pymethods]
impl SandboxProcess {
    /// Advisories for this launch in reporting order.
    #[getter]
    fn warnings(&self) -> Vec<LaunchWarning> {
        self.state
            .warnings
            .iter()
            .map(|warning| LaunchWarning {
                code: warning.code.to_owned(),
                message: warning.message.to_owned(),
            })
            .collect()
    }

    /// Returns the native process identifier.
    fn id(&self, py: Python<'_>) -> PyResult<u32> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let child = state.child.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })?;
            Ok(child.id())
        })
        .map_err(process_call_error)
    }

    /// Returns whether stdin is connected to a pipe.
    fn has_stdin(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stdin)
    }

    /// Returns whether stdout is connected to a pipe.
    fn has_stdout(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stdout)
    }

    /// Returns whether stderr is connected to a pipe.
    fn has_stderr(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stderr)
    }

    /// Reads up to `size` bytes from stdout.
    fn read_stdout(&self, py: Python<'_>, size: usize) -> PyResult<Py<PyBytes>> {
        read_stream(py, &self.state, StreamKind::Stdout, size)
    }

    /// Reads up to `size` bytes from stderr.
    fn read_stderr(&self, py: Python<'_>, size: usize) -> PyResult<Py<PyBytes>> {
        read_stream(py, &self.state, StreamKind::Stderr, size)
    }

    /// Writes bytes to stdin and returns the number written.
    fn write_stdin(&self, py: Python<'_>, data: Vec<u8>) -> PyResult<usize> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let mut stream = state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take()
                .ok_or_else(|| ProcessCallError::Stream(ProcessAccessError::StreamUnavailable))?;
            let result = stream.write(&data).map_err(|source| {
                ProcessCallError::Stream(ProcessAccessError::WriteFailed { source })
            });
            state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .replace(stream);
            result
        })
        .map_err(process_call_error)
    }

    /// Closes the stdin pipe.
    fn close_stdin(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take();
            Ok(())
        })
        .map_err(process_call_error)
    }

    /// Returns the result without waiting, or `None` while running.
    fn try_wait(&self, py: Python<'_>) -> PyResult<Option<ProcessResult>> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let mut child = state.child.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })?;
            if let Some(status) = *state.completed_status.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })? {
                return Ok(Some(ProcessResult { exit_code: status }));
            }
            let status = child.try_wait().map_err(ProcessCallError::Native)?;
            if let Some(value) = status_value(status) {
                *state.completed_status.lock().map_err(|_| {
                    ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                })? = Some(value);
                return Ok(Some(ProcessResult { exit_code: value }));
            }
            Ok(None)
        })
        .map_err(process_call_error)
    }

    /// Waits until the process exits or its configured timeout fires.
    fn wait(&self, py: Python<'_>) -> PyResult<ProcessResult> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            loop {
                {
                    let mut child = state.child.lock().map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })?;
                    if let Some(status) = *state.completed_status.lock().map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })? {
                        return Ok(ProcessResult { exit_code: status });
                    }
                    if let Some(value) =
                        status_value(child.try_wait().map_err(ProcessCallError::Native)?)
                    {
                        *state.completed_status.lock().map_err(|_| {
                            ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                        })? = Some(value);
                        return Ok(ProcessResult { exit_code: value });
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
        .map_err(process_call_error)
    }

    /// Terminates and confirms the complete sandbox boundary.
    fn kill(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            terminate_child(&state)
        })
        .map_err(process_call_error)
    }

    /// Terminates the process if needed and releases its native streams.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            {
                let mut lifecycle = state.lifecycle.lock().map_err(|_| {
                    ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                })?;
                while lifecycle.closing && !lifecycle.closed {
                    lifecycle = state.no_active_operations.wait(lifecycle).map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })?;
                }
                if lifecycle.closed {
                    return Ok(());
                }
                lifecycle.closing = true;
            }
            let termination = terminate_child(&state);
            let completion = (|| {
                let mut lifecycle = state
                    .lifecycle
                    .lock()
                    .map_err(|_| ProcessAccessError::ProcessStateUnavailable)?;
                while lifecycle.active_operations != 0 {
                    lifecycle = state
                        .no_active_operations
                        .wait(lifecycle)
                        .map_err(|_| ProcessAccessError::ProcessStateUnavailable)?;
                }
                lifecycle.closed = true;
                lifecycle.closing = false;
                state.no_active_operations.notify_all();
                Ok(())
            })();
            combine_close_results(termination, completion)
        })
        .map_err(process_call_error)
    }

    /// Compatibility alias for `wait()`.
    fn wait_for(&self, py: Python<'_>) -> PyResult<ProcessResult> {
        self.wait(py)
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        Python::attach(|py| self.close(py))?;
        Ok(false)
    }
}

#[derive(Clone, Copy)]
enum StreamKind {
    Stdin,
    Stdout,
    Stderr,
}

fn stream_present(py: Python<'_>, state: &Arc<ChildState>, stream: StreamKind) -> PyResult<bool> {
    let state = Arc::clone(state);
    py.detach(move || {
        let _operation = begin_operation(&state)?;
        let present = match stream {
            StreamKind::Stdin => state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
            StreamKind::Stdout => state
                .stdout
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
            StreamKind::Stderr => state
                .stderr
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
        };
        Ok(present)
    })
    .map_err(process_call_error)
}

fn begin_operation(state: &Arc<ChildState>) -> Result<OperationGuard, ProcessCallError> {
    let mut lifecycle = state
        .lifecycle
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    if lifecycle.closing || lifecycle.closed {
        return Err(ProcessCallError::Process(ProcessAccessError::ProcessClosed));
    }
    lifecycle.active_operations += 1;
    Ok(OperationGuard {
        state: Arc::clone(state),
    })
}

fn terminate_child(state: &Arc<ChildState>) -> Result<(), ProcessCallError> {
    let mut child = state
        .child
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    let mut completed_status = state
        .completed_status
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    if completed_status.is_some() {
        return Ok(());
    }
    child.kill().map_err(ProcessCallError::Native)?;
    *completed_status = Some(None);
    Ok(())
}

// Preserve independently returned failures without retrying or changing
// either operation. Lifecycle completion follows the termination attempt.
fn combine_close_results(
    termination: Result<(), ProcessCallError>,
    completion: Result<(), ProcessAccessError>,
) -> Result<(), ProcessCallError> {
    match (termination, completion) {
        (Err(primary), Err(secondary)) => Err(ProcessCallError::CloseWithRelated {
            primary: Box::new(primary),
            secondary,
        }),
        (Err(primary), Ok(())) => Err(primary),
        (Ok(()), Err(secondary)) => Err(ProcessCallError::Process(secondary)),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn read_stream(
    py: Python<'_>,
    state: &Arc<ChildState>,
    stream: StreamKind,
    size: usize,
) -> PyResult<Py<PyBytes>> {
    if size == 0 {
        return Ok(PyBytes::new(py, &[]).unbind());
    }
    let state = Arc::clone(state);
    let bytes = py
        .detach(move || {
            let _operation = begin_operation(&state)?;
            let target = match stream {
                StreamKind::Stdout => &state.stdout,
                StreamKind::Stderr => &state.stderr,
                StreamKind::Stdin => {
                    return Err(ProcessCallError::Stream(
                        ProcessAccessError::StreamDirectionUnsupported,
                    ));
                }
            };
            let mut stream = target
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take()
                .ok_or_else(|| ProcessCallError::Stream(ProcessAccessError::StreamUnavailable))?;
            let result = (|| {
                let mut bytes = vec![0_u8; size];
                let count = stream.read(&mut bytes).map_err(|source| {
                    ProcessCallError::Stream(ProcessAccessError::ReadFailed { source })
                })?;
                bytes.truncate(count);
                Ok::<_, ProcessCallError>(bytes)
            })();
            target
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .replace(stream);
            result
        })
        .map_err(process_call_error)?;
    Ok(PyBytes::new(py, &bytes).unbind())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_result_retains_independently_returned_failures() {
        // Pure typed results exercise the private presentation contract, not
        // native lifecycle behavior or any mechanism for inducing failure.
        let primary = || {
            ProcessCallError::Native(cageforge::SandboxExecutionError::Kill {
                source: Box::new(std::io::Error::other("fixture")),
            })
        };
        let secondary = || ProcessAccessError::ProcessStateUnavailable;
        let Err(combined) = combine_close_results(Err(primary()), Err(secondary())) else {
            panic!("expected both failures");
        };
        let first = process_call_report(&primary());
        let second = secondary().diagnostic_report();
        let report = process_call_report(&combined);
        assert_eq!(report, first.clone().with_related(second.clone()));
        assert_eq!(report.related.len(), 1);
        Python::initialize();
        Python::attach(|py| {
            let exception = process_call_error(combined);
            assert!(exception.is_instance_of::<CageforgeProcessError>(py));
            let json: String = exception
                .value(py)
                .getattr("diagnostic_json")
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&json).unwrap(),
                serde_json::to_value(&report).unwrap()
            );
        });

        let Err(first_only) = combine_close_results(Err(primary()), Ok(())) else {
            panic!("expected primary failure");
        };
        assert_eq!(process_call_report(&first_only), first);
        let Err(second_only) = combine_close_results(Ok(()), Err(secondary())) else {
            panic!("expected secondary failure");
        };
        assert_eq!(process_call_report(&second_only), second);
        assert!(combine_close_results(Ok(()), Ok(())).is_ok());
        let Err(repeated) = combine_close_results(
            Err(ProcessCallError::Process(secondary())),
            Err(secondary()),
        ) else {
            panic!("expected repeated failures");
        };
        let repeated_report = process_call_report(&repeated);
        assert_eq!(repeated_report.code, repeated_report.related[0].code);
    }
}
