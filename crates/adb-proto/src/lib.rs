pub mod auth;
pub mod compress;
pub mod error;
pub mod features;
pub mod packet;
pub mod pairing;
pub mod proto;
pub mod scheduler;
pub mod shell;
pub mod smartsocket;
pub mod sync;
pub mod tls_cert;

pub use auth::{AUTH_TOKEN_SIZE, AdbKeyPair, AdbPublicKey};
pub use tls_cert::{
    AdbTlsIdentity, ClientKeyAuthorizer, cert_sha256_fingerprint, extract_rsa_pubkey_from_cert,
    adb_ca_issuer_name, adb_key_sha256_hex, hardened_rustcrypto_provider,
    make_adb_client_tls_config, make_adb_client_tls_config_multi, make_adb_server_tls_config,
    make_adb_server_tls_config_with_hints, make_adb_server_tls_config_with_keys,
    parse_adb_ca_issuer,
};
pub use compress::{
    DEFAULT_MAX_DECOMPRESS_BYTES, SyncCompression, SyncStreamDecoder, SyncStreamEncoder,
    compress_buffer, decompress_buffer, decompress_buffer_with_limit,
};
pub use error::{ProtoError, Result};
pub use features::{
    DeviceBanner, FEATURE_ABB, FEATURE_ABB_EXEC, FEATURE_APEX, FEATURE_APP_INFO, FEATURE_CMD,
    FEATURE_DELAYED_ACK, FEATURE_DEVRAW, FEATURE_FIXED_PUSH_MKDIR,
    FEATURE_FIXED_PUSH_SYMLINK_TIMESTAMP, FEATURE_LIBUSB, FEATURE_LS_V2, FEATURE_OPENSCREEN_MDNS,
    FEATURE_PUSH_SYNC, FEATURE_REMOUNT_SHELL, FEATURE_SENDRECV_V2, FEATURE_SENDRECV_V2_BROTLI,
    FEATURE_SENDRECV_V2_DRY_RUN_SEND, FEATURE_SENDRECV_V2_LZ4, FEATURE_SENDRECV_V2_ZSTD,
    FEATURE_SERVER_STATUS, FEATURE_SHELL_V2, FEATURE_STAT_V2, FEATURE_TLS, FEATURE_TRACK_APP,
    FEATURE_TRACK_MDNS, HOST_FEATURES, build_host_banner, host_features_reply, intersect_features,
};
pub use packet::{
    A_STLS_VERSION, A_VERSION, A_VERSION_MIN, A_VERSION_SKIP_CHECKSUM, AUTH_RSAPUBLICKEY,
    AUTH_SIGNATURE, AUTH_TOKEN, Command, HEADER_SIZE, INITIAL_DELAYED_ACK_BYTES, MAX_PAYLOAD,
    MAX_PAYLOAD_LIMIT, MAX_PAYLOAD_V1, Packet, PacketHeader, compute_checksum,
};
pub use scheduler::TxScheduler;
pub use shell::{
    SHELL_HEADER_SIZE, SHELL_MAX_PAYLOAD, ShellPacketId, ShellServiceSpec, decode_shell_header,
    encode_shell_header, format_window_size, parse_window_size,
};
pub use smartsocket::{
    ADB_SERVER_VERSION, DEFAULT_ADB_PORT, ForwardSpec, TransportTarget, parse_host_prefix,
    read_protocol_bytes, read_protocol_string, read_status, write_fail, write_okay,
    write_protocol_bytes, write_protocol_string,
};
pub use sync::{
    ID_DATA, ID_DENT_V1, ID_DENT_V2, ID_DONE, ID_FAIL, ID_LIST_V1, ID_LIST_V2, ID_LSTAT_V1,
    ID_LSTAT_V2, ID_OKAY, ID_QUIT, ID_RECV_V1, ID_RECV_V2, ID_SEND_V1, ID_SEND_V2, ID_STAT_V1,
    ID_STAT_V2, SYNC_DATA_MAX, SyncDentV1, SyncDentV2, SyncFlags, SyncRecvV2, SyncSendV2,
    SyncStatV1, SyncStatV2,
};
