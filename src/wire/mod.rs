//! PostgreSQL 3.2 线协议层：零拷贝单遍后端消息解析与零额外分配前端报文编码。
//!
//! 本模块不持有连接状态、不执行网络 I/O：
//! - 后端解析直接借用接收缓冲切片，在整帧边界内一次性完成长度、计数、NUL 终止与 UTF-8 校验，
//!   校验通过后的迭代器均不可失败且满足 [`ExactSizeIterator`] 契约。
//! - 前端编码在写入前核对最大字节限额并直接追加至调用方缓冲。

mod backend;
pub(crate) mod frontend;

pub use backend::{
    Authentication, BackendKeyData, BackendMessage, CommandTag, CopyResponse, CopyResponseIter,
    DataRow, DataRowIter, ErrorFieldsIter, ErrorResponse, FieldDescription, Frame, FrameParse,
    MAX_CANCEL_KEY_LEN, MIN_CANCEL_KEY_LEN, PROTOCOL_VERSION, ParameterDescription,
    ParameterDescriptionIter, ProtocolError, ProtocolNegotiation, RowDescription,
    RowDescriptionIter, StringList, StringListIter, TransactionStatus, parse_backend,
    parse_command_tag, parse_frame,
};
pub use frontend::{
    MAX_STARTUP_PACKET_LEN, encode_bind, encode_cancel, encode_close_portal,
    encode_close_statement, encode_copy_data, encode_copy_data_batch, encode_copy_done,
    encode_copy_fail, encode_describe_portal, encode_describe_statement, encode_execute,
    encode_flush, encode_parse, encode_sasl_initial, encode_sasl_response, encode_simple_query,
    encode_ssl_request, encode_startup, encode_sync, encode_terminate,
};

pub(crate) use backend::{
    RawFieldSpan, common_command_tag, diagnostic_fields, frame_header,
    match_fused_exec_group_member, match_fused_exec_ready, match_fused_one_row_group_member,
    match_fused_one_row_ready, match_fused_ready_for_query, match_fused_select1_group_member,
    match_fused_select1_ready, match_fused_simple_cmd_ready, match_fused_single_tx_exec,
    match_fused_single_tx_one_row, parse_command_complete, parse_data_row, parse_ready_for_query,
    parse_row_description, parse_scalar_data_row, parse_single_column_data_row,
};
pub(crate) use frontend::{
    BakedBindTemplate, CLOSE_MESSAGE_OVERHEAD, CheckedStartup, PortalName, StatementName,
    encode_bind_validated, encode_close_portal_validated, encode_close_statement_validated,
    encode_describe_statement_validated, encode_execute_validated, encode_parse_validated,
    encode_prepared_bind_execute_staged, validate_startup_extra_parameters,
};
