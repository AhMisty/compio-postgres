//! `postgres-types` 生态桥接（启用 `postgres-types` 特性时可用）。

use ::postgres_types::{Format as PostgresFormat, FromSql, IsNull, ToSql, Type};
use bytes::BytesMut;

use super::{CodecError, EncodedValue, Format, Oid, RawValue, check_storage_length};

/// 使用 `postgres-types::FromSql` 解码原始列值（`FromSql` 仅定义二进制非空载荷解码，SQL NULL 同时支持文本与二进制格式）。
#[inline]
pub fn decode_postgres<'a, T: FromSql<'a>>(
    ty: &Type,
    value: RawValue<'a>,
) -> Result<T, CodecError> {
    if value.oid != Oid(ty.oid()) || !T::accepts(ty) {
        return Err(CodecError::WrongType {
            oid: value.oid,
            format: value.format,
        });
    }
    match value.bytes {
        None => T::from_sql_null(ty).map_err(|err| {
            if err.is::<::postgres_types::WasNull>() {
                CodecError::UnexpectedNull
            } else {
                CodecError::Conversion(err)
            }
        }),
        Some(bytes) => {
            if value.format != Format::Binary {
                return Err(CodecError::WrongType {
                    oid: value.oid,
                    format: value.format,
                });
            }
            T::from_sql(ty, bytes).map_err(CodecError::Conversion)
        }
    }
}

/// 以 `postgres-types::ToSql` 选用的格式编码参数，限制返回值的长度和容量。
///
/// 第三方编码器直接写入 `BytesMut`，其临时分配在编码完成后才能核对。
pub fn encode_postgres<T: ToSql>(
    ty: &Type,
    value: &T,
    max_bytes: usize,
) -> Result<EncodedValue, CodecError> {
    let format = match value.encode_format(ty) {
        PostgresFormat::Text => Format::Text,
        PostgresFormat::Binary => Format::Binary,
    };
    if !T::accepts(ty) {
        return Err(CodecError::WrongType {
            oid: Oid(ty.oid()),
            format,
        });
    }
    // `max_bytes >= 64` 时延迟至非空编码阶段按需分配，令 SQL NULL 零堆分配；小预算时按 `max_bytes` 预留避免默认块分配超限。
    let mut buf = if max_bytes >= 64 {
        BytesMut::new()
    } else {
        BytesMut::with_capacity(max_bytes)
    };
    match value.to_sql(ty, &mut buf).map_err(CodecError::Conversion)? {
        IsNull::Yes => Ok(EncodedValue::null(Oid(ty.oid()), format)),
        IsNull::No => {
            check_storage_length(buf.len(), max_bytes)?;
            if check_storage_length(buf.capacity(), max_bytes).is_ok() {
                // `BytesMut` 容量已在 `max_bytes` 预算内时直接零拷贝冻结，免去二次堆分配与整段复制。
                return EncodedValue::from_frozen_bytes(
                    Oid(ty.oid()),
                    format,
                    buf.freeze(),
                    max_bytes,
                );
            }
            let mut compact = Vec::new();
            compact
                .try_reserve_exact(buf.len())
                .map_err(|_| CodecError::Allocation)?;
            compact.extend_from_slice(&buf);
            EncodedValue::from_raw(Oid(ty.oid()), format, Some(compact), max_bytes)
        }
    }
}
