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
            state
                .streams
                .write_stdin(&data)
                .map_err(ProcessCallError::Stream)
        })
        .map_err(process_call_error)
    }

    /// Closes the stdin pipe.
    fn close_stdin(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            state.streams.close_stdin();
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
                // No new operation can start while closing. Release endpoints
                // before notifying concurrent close callers.
                drop(lifecycle);
                state.streams.close();
                let mut lifecycle = state
                    .lifecycle
                    .lock()
                    .map_err(|_| ProcessAccessError::ProcessStateUnavailable)?;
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
        match stream {
            StreamKind::Stdin => state.streams.has_stdin(),
            StreamKind::Stdout => state.streams.has_stdout(),
            StreamKind::Stderr => state.streams.has_stderr(),
        }
        .map_err(ProcessCallError::Stream)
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
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::InvalidReadSize))?;
            bytes.resize(size, 0);
            let count = match stream {
                StreamKind::Stdout => state.streams.read_stdout(&mut bytes),
                StreamKind::Stderr => state.streams.read_stderr(&mut bytes),
                StreamKind::Stdin => Err(ProcessAccessError::StreamDirectionUnsupported),
            }
            .map_err(ProcessCallError::Stream)?;
            bytes.truncate(count);
            Ok(bytes)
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

    use std::io::{self, Read, Write};
    use std::process::ExitStatus;
    use std::sync::mpsc;
    use std::time::Duration;

    struct TestChild(Option<TestPipe>, Option<TestPipe>, Option<TestPipe>);

    struct TestPipe {
        closed: mpsc::Sender<()>,
        writing: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    }

    impl cageforge::SandboxChild for TestChild {
        type Error = cageforge::SandboxExecutionError;
        fn id(&self) -> u32 {
            1
        }
        fn stdin(&mut self) -> Option<&mut dyn Write> {
            None
        }
        fn stdout(&mut self) -> Option<&mut dyn Read> {
            None
        }
        fn stderr(&mut self) -> Option<&mut dyn Read> {
            None
        }
        fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
            Some(Box::new(self.0.take()?))
        }
        fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
            Some(Box::new(self.1.take()?))
        }
        fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
            Some(Box::new(self.2.take()?))
        }
        fn try_wait(&mut self) -> Result<Option<ExitStatus>, Self::Error> {
            Ok(None)
        }
        fn wait(&mut self) -> Result<ExitStatus, Self::Error> {
            unreachable!()
        }
        fn kill(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    impl TestPipe {
        fn new(closed: &mpsc::Sender<()>) -> Self {
            Self {
                closed: closed.clone(),
                writing: None,
            }
        }
    }

    impl Read for TestPipe {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for TestPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some((started, resume)) = self.writing.take() {
                started.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for TestPipe {
        fn drop(&mut self) {
            let _ = self.closed.send(());
        }
    }

    #[test]
    fn close_releases_detached_streams_while_the_python_object_is_alive() {
        Python::initialize();
        let (tx, closed) = mpsc::channel();
        let child = TestChild(
            Some(TestPipe::new(&tx)),
            Some(TestPipe::new(&tx)),
            Some(TestPipe::new(&tx)),
        );
        let process = SandboxProcess {
            state: Arc::new(ChildState::new(Box::new(child))),
        };
        Python::attach(|py| {
            process.close(py).unwrap();
            process.close(py).unwrap();
        });
        assert_eq!(closed.try_iter().count(), 3);
        drop(process);
    }

    #[test]
    fn close_stdin_during_a_write_cannot_restore_the_pipe() {
        Python::initialize();
        let (tx, closed) = mpsc::channel();
        let (started, ready) = mpsc::channel();
        let (resume, waiting) = mpsc::channel();
        let pipe = TestPipe {
            closed: tx,
            writing: Some((started, waiting)),
        };
        let child = TestChild(Some(pipe), None, None);
        let process = Arc::new(SandboxProcess {
            state: Arc::new(ChildState::new(Box::new(child))),
        });
        let writer = process.clone();
        let writing = std::thread::spawn(move || {
            Python::attach(|py| writer.write_stdin(py, vec![1]).unwrap())
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        Python::attach(|py| process.close_stdin(py).unwrap());
        resume.send(()).unwrap();
        assert_eq!(writing.join().unwrap(), 1);
        assert!(!Python::attach(|py| process.has_stdin(py).unwrap()));
        assert_eq!(closed.try_iter().count(), 1);
    }
}
