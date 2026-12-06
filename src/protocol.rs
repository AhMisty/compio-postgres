//! PostgreSQL 3.2 公开协议原语子模块。
//!
//! 面向需要直接解析或编码 PostgreSQL 3.2 帧的底层集成方，提供零拷贝后端帧解析器与
//! 前端报文编码器。常规数据库访问请直接使用根模块暴露的 [`crate::Connection`] 与 [`crate::Executor`]。

pub use crate::wire::{
    Authentication, BackendKeyData, BackendMessage, CommandTag, CopyResponse, CopyResponseIter,
    DataRow, DataRowIter, ErrorFieldsIter, ErrorResponse, FieldDescription, Frame, FrameParse,
    MAX_CANCEL_KEY_LEN, MAX_STARTUP_PACKET_LEN, MIN_CANCEL_KEY_LEN, PROTOCOL_VERSION,
    ParameterDescription, ParameterDescriptionIter, ProtocolError, ProtocolNegotiation,
    RowDescription, RowDescriptionIter, StringList, StringListIter, TransactionStatus, encode_bind,
    encode_cancel, encode_close_portal, encode_close_statement, encode_copy_data,
    encode_copy_data_batch, encode_copy_done, encode_copy_fail, encode_describe_portal,
    encode_describe_statement, encode_execute, encode_flush, encode_parse, encode_sasl_initial,
    encode_sasl_response, encode_simple_query, encode_ssl_request, encode_startup, encode_sync,
    encode_terminate, parse_backend, parse_command_tag, parse_frame,
};
