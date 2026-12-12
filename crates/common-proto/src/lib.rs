pub mod v1 {
    tonic::include_proto!("nal.v1");
}
pub use v1::*;
pub mod m2 {
    tonic::include_proto!("nal.m2");
    pub type ApprovalGrantV2 = Grant;
}
pub mod internal {
    pub mod v2 {
        tonic::include_proto!("nal.internal.v2");
    }
}
pub mod ipc {
    pub mod v1 {
        tonic::include_proto!("nal.ipc.v1");
    }
}
pub const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_INTERNAL_V2_BODY: usize = MAX_ENVELOPE_BYTES + 1024;
pub const MAX_GRPC_MESSAGE: usize = 5 * 1024 * 1024;
