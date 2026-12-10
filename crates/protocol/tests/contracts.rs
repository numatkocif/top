use bytes::Bytes;
use proxy_protocol::{
    Control, Datagram, MAX_CONTROL_FRAME, Policy, Target, read_frame, write_frame,
};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

#[tokio::test]
async fn control_frames_have_an_exact_wire_fixture() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    let golden = b"\x00\x00\x00\x0b\"heartbeat\"";
    write_frame(&mut writer, &Control::Heartbeat).await.unwrap();
    writer.shutdown().await.unwrap();
    let mut encoded = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut encoded)
        .await
        .unwrap();
    assert_eq!(encoded, golden);
    let mut fixture = golden.as_slice();
    assert!(matches!(
        read_frame(&mut fixture).await.unwrap(),
        Control::Heartbeat
    ));
}

#[tokio::test]
async fn oversized_frame_is_rejected_before_waiting_for_payload() {
    let (mut writer, mut reader) = tokio::io::duplex(8);
    writer
        .write_u32((MAX_CONTROL_FRAME + 1) as u32)
        .await
        .unwrap();
    let error = read_frame::<Control>(&mut reader).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn datagram_fixture_round_trips_and_truncated_header_fails() {
    let golden =
        Bytes::from_static(b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x08\x08\x08\x08\x00\x35payload");
    let decoded = Datagram::decode(golden.clone()).unwrap();
    assert_eq!(decoded.session_id, Uuid::nil());
    assert_eq!(decoded.target, Target::Ip("8.8.8.8:53".parse().unwrap()));
    assert_eq!(decoded.payload, b"payload".as_slice());
    assert_eq!(decoded.encode().unwrap(), golden);
    assert!(Datagram::decode(golden.slice(..21)).is_err());
}

#[test]
fn default_policy_denies_local_and_special_ranges_with_exact_exceptions() {
    let private = "127.0.0.1:8080".parse().unwrap();
    for blocked in [
        "127.0.0.1:8080",
        "[::ffff:127.0.0.1]:8080",
        "169.254.169.254:80",
        "[fd00::1]:80",
        "[2001:db8::1]:80",
        "198.51.100.1:80",
        "8.8.8.8:25",
    ] {
        assert!(
            Policy::default()
                .check_addr(blocked.parse().unwrap())
                .is_err(),
            "{blocked}"
        );
    }
    assert!(
        Policy::default()
            .check_addr("8.8.8.8:443".parse().unwrap())
            .is_ok()
    );
    let scoped = Policy {
        allowed_targets: vec![private],
        ..Policy::default()
    };
    assert!(scoped.check_addr(private).is_ok());
    assert!(
        scoped
            .check_addr("127.0.0.1:8081".parse().unwrap())
            .is_err()
    );
}

#[test]
fn secret_file_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    proxy_protocol::publish_secret(&path, b"first").unwrap();
    assert!(proxy_protocol::publish_secret(&path, b"second").is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"first");
}
