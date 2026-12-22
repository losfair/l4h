//! The gVNIC status register and completion watchdog with a controlled clock.
#[path = "../host/l4h-nicd-gvnic/src/gvnic/health.rs"]
mod health;

#[test]
fn reset_takes_precedence_over_carrier() {
    assert_eq!(health::link(0), Some(false));
    assert_eq!(health::link(0x04), Some(true));
    assert_eq!(health::link(0x06), None); // reset requested while link is up
    assert_eq!(health::link(0x10), None); // already reset
    assert_eq!(health::link(u32::MAX), None); // inaccessible BAR
}

#[test]
fn only_uninterrupted_pending_work_times_out() {
    let mut tx = health::TxWatch::default();
    assert!(!tx.stalled(Some(7), 0, 50));
    assert!(!tx.stalled(None, 50, 50)); // idle or link down
    assert!(!tx.stalled(Some(7), 500, 50));
    assert!(!tx.stalled(Some(7), 549, 50));
    assert!(tx.stalled(Some(7), 550, 50));
}

#[test]
fn completion_wrap_and_clock_regression_restart_the_interval() {
    let mut tx = health::TxWatch::default();
    assert!(!tx.stalled(Some(u32::MAX), 100, 50));
    assert!(!tx.stalled(Some(0), 150, 50));
    assert!(!tx.stalled(Some(0), 149, 50));
    assert!(!tx.stalled(Some(0), 198, 50));
    assert!(tx.stalled(Some(0), 199, 50));
}
