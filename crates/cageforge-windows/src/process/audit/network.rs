// SPDX-License-Identifier: Apache-2.0

//! Outbound WFP denials. Render only the endpoint, protocol and run-time filter ID.

use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::time::Instant;

use cageforge_backend_api::{
    DiagnosticTraceRecorder, WindowsNetworkAuditResult, WindowsNetworkDenial,
};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_VARIANT, EvtCreateRenderContext, EvtNext, EvtRender, EvtRenderContextValues,
    EvtRenderEventValues, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64,
};
use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
use windows_sys::core::w;

use super::{EventHandle, FAILURE_KEYWORD, SCAN_LIMIT, notification, subscribe};

pub(super) struct Subscription {
    pub(super) stream: EventHandle,
    signal: OwnedHandle,
    context: EventHandle,
}

impl Subscription {
    #[allow(unsafe_code)]
    pub(super) fn open(pid: u32, system: &str) -> Result<Self, u32> {
        // 5157 uses ProcessID in decimal. %%14593 is the Outbound direction token.
        let filter = format!(
            "*[System[{system} and EventID=5157 and band(Keywords,{FAILURE_KEYWORD})]] and *[EventData[Data[@Name='ProcessID']={pid} and Data[@Name='Direction']='%%14593']]"
        );
        let paths = [
            w!("Event/EventData/Data[@Name='DestAddress']"),
            w!("Event/EventData/Data[@Name='DestPort']"),
            w!("Event/EventData/Data[@Name='Protocol']"),
            w!("Event/EventData/Data[@Name='FilterRTID']"),
        ];
        let raw = unsafe {
            EvtCreateRenderContext(paths.len() as u32, paths.as_ptr(), EvtRenderContextValues)
        };
        if raw == 0 {
            return Err(unsafe { GetLastError() });
        }
        let context = EventHandle(raw);
        let signal = notification()?;
        let stream = subscribe(&filter, &signal)?;
        Ok(Self {
            stream,
            signal,
            context,
        })
    }

    #[allow(unsafe_code)]
    pub(super) fn collect(
        &self,
        deadline: Instant,
        recorder: &mut DiagnosticTraceRecorder,
        status: &mut WindowsNetworkAuditResult,
    ) -> Result<(), u32> {
        let mut count = 0;
        let signal = self.signal.as_raw_handle();
        loop {
            // Reset before draining. A delivery during the drain sets the signal again.
            if unsafe { ResetEvent(signal) } == 0 {
                return Err(unsafe { GetLastError() });
            }
            loop {
                let mut raw = 0;
                let mut returned = 0;
                if unsafe { EvtNext(self.stream.0, 1, &mut raw, 0, 0, &mut returned) } == 0 {
                    let code = unsafe { GetLastError() };
                    if matches!(code, ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT) {
                        break;
                    }
                    return Err(code);
                }
                if raw == 0 {
                    return Err(ERROR_INVALID_DATA);
                }
                let event = EventHandle(raw);
                if returned != 1 {
                    return Err(ERROR_INVALID_DATA);
                }
                if count == SCAN_LIMIT {
                    status.additional_records = true;
                    return Ok(());
                }
                recorder.record_windows_network_denial(self.decode(&event)?);
                count += 1;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match unsafe { WaitForSingleObject(signal, remaining.as_millis().max(1) as u32) } {
                WAIT_OBJECT_0 => continue,
                WAIT_TIMEOUT => break,
                _ => return Err(unsafe { GetLastError() }),
            }
        }
        status.delivery_timed_out = count == 0;
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn decode(&self, event: &EventHandle) -> Result<WindowsNetworkDenial, u32> {
        // The four values and any pointed-to strings share this aligned buffer.
        let mut buffer = [EVT_VARIANT::default(); 64];
        let mut used = 0;
        let mut count = 0;
        let capacity = std::mem::size_of_val(&buffer);
        if unsafe {
            EvtRender(
                self.context.0,
                event.0,
                EvtRenderEventValues,
                capacity as u32,
                buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        let used = used as usize;
        let header = 4 * std::mem::size_of::<EVT_VARIANT>();
        if count != 4 || !(header..=capacity).contains(&used) {
            return Err(ERROR_INVALID_DATA);
        }
        let text = |value: &EVT_VARIANT| -> Result<String, u32> {
            if value.Type != EvtVarTypeString as u32 {
                return Err(ERROR_INVALID_DATA);
            }
            let ptr = unsafe { value.Anonymous.StringVal };
            let offset = (ptr as usize)
                .checked_sub(buffer.as_ptr() as usize)
                .ok_or(ERROR_INVALID_DATA)?;
            if !ptr.is_aligned() || !(header..used).contains(&offset) {
                return Err(ERROR_INVALID_DATA);
            }
            let units = unsafe { std::slice::from_raw_parts(ptr, (used - offset) / 2) };
            let end = units
                .iter()
                .position(|&c| c == 0)
                .ok_or(ERROR_INVALID_DATA)?;
            String::from_utf16(&units[..end]).map_err(|_| ERROR_INVALID_DATA)
        };
        let number = |value: &EVT_VARIANT| -> Result<u64, u32> {
            match value.Type as i32 {
                ty if ty == EvtVarTypeUInt16 => Ok(u64::from(unsafe { value.Anonymous.UInt16Val })),
                ty if ty == EvtVarTypeUInt32 => Ok(u64::from(unsafe { value.Anonymous.UInt32Val })),
                ty if ty == EvtVarTypeUInt64 => Ok(unsafe { value.Anonymous.UInt64Val }),
                _ => text(value)?.parse().map_err(|_| ERROR_INVALID_DATA),
            }
        };
        Ok(WindowsNetworkDenial {
            destination_address: text(&buffer[0])?.parse().map_err(|_| ERROR_INVALID_DATA)?,
            destination_port: number(&buffer[1])?
                .try_into()
                .map_err(|_| ERROR_INVALID_DATA)?,
            protocol: number(&buffer[2])?
                .try_into()
                .map_err(|_| ERROR_INVALID_DATA)?,
            filter_id: number(&buffer[3])?,
        })
    }
}
