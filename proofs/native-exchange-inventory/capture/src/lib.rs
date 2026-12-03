//! Process-local sink for compiled instrumentation. No external inventory format or replay input.
use serde_json::Value;
use std::sync::Mutex;
enum Session {
    Fresh,
    Active(Vec<Value>),
    Finished,
}
static SESSION: Mutex<Session> = Mutex::new(Session::Fresh);
pub fn begin() -> Result<(), &'static str> {
    let mut session = SESSION.lock().unwrap();
    if !matches!(*session, Session::Fresh) {
        return Err("capture already started");
    }
    *session = Session::Active(Vec::new());
    Ok(())
}
#[doc(hidden)]
pub fn observe_internal(record: Value) {
    let mut session = SESSION.lock().unwrap();
    let Session::Active(records) = &mut *session else {
        panic!("observation outside capture")
    };
    records.push(record);
}
pub fn finish() -> Result<Vec<Value>, &'static str> {
    let mut session = SESSION.lock().unwrap();
    match std::mem::replace(&mut *session, Session::Finished) {
        Session::Active(records) => Ok(records),
        _ => Err("capture not active"),
    }
}
