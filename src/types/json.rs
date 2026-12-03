//! `json`、`jsonb`、`jsonpath` 零拷贝视图与基于 `serde_json` 的零 DOM 泛型编解码。

use super::{
    CodecError, Decode, Format, Oid, Parameter, RawValue, TypedParameter, err_invalid,
    err_invalid_utf8,
};

/// 零拷贝 `json` / `jsonb` 文本借用视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonText<'a>(pub &'a str);

impl<'a> JsonText<'a> {
    /// 以零拷贝方式构造 `Oid::JSON` 绑定参数（无需堆分配）。
    #[must_use]
    #[inline]
    pub const fn as_json_parameter(self) -> Parameter<'a> {
        Parameter::json(self.0)
    }

    /// 以零拷贝方式构造 `Oid::JSONB` 绑定参数（写出时自动前置版本字节 `0x01`，无需堆分配）。
    #[must_use]
    #[inline]
    pub const fn as_jsonb_parameter(self) -> Parameter<'a> {
        Parameter::jsonb(self.0)
    }
}

impl<'a> TypedParameter<'a> for JsonText<'a> {
    const DEFAULT_OID: Oid = Oid::JSONB;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        self.as_jsonb_parameter()
    }
}

impl<'a> From<JsonText<'a>> for Parameter<'a> {
    #[inline]
    fn from(value: JsonText<'a>) -> Self {
        value.as_jsonb_parameter()
    }
}

impl<'a> Decode<'a> for JsonText<'a> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::JSON || oid == Oid::JSONB
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::JSON, Oid::JSONB], false)?;
        let payload = if value.oid == Oid::JSONB && value.format == Format::Binary {
            let (&version, rest) = bytes
                .split_first()
                .ok_or_else(|| err_invalid("truncated jsonb version byte"))?;
            if version != 1 {
                return Err(err_invalid("unsupported jsonb binary version"));
            }
            rest
        } else {
            bytes
        };
        std::str::from_utf8(payload)
            .map(Self)
            .map_err(|_| err_invalid_utf8())
    }
}

/// 零拷贝 PostgreSQL `jsonpath` 文本视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonPath<'a>(pub &'a str);

impl<'a> JsonPath<'a> {
    /// 以 `Oid::JSONPATH` 零拷贝构造绑定参数。
    #[must_use]
    #[inline]
    pub const fn as_parameter(self) -> Parameter<'a> {
        Parameter::jsonpath(self.0)
    }
}

impl<'a> TypedParameter<'a> for JsonPath<'a> {
    const DEFAULT_OID: Oid = Oid::JSONPATH;
    const DEFAULT_FORMAT: Format = Format::Text;
    #[inline]
    fn into_parameter(self) -> Parameter<'a> {
        self.as_parameter()
    }
}

impl<'a> From<JsonPath<'a>> for Parameter<'a> {
    #[inline]
    fn from(value: JsonPath<'a>) -> Self {
        value.as_parameter()
    }
}

impl<'a> Decode<'a> for JsonPath<'a> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::JSONPATH
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::JSONPATH], false)?;
        let payload = if value.format == Format::Binary {
            let (&version, rest) = bytes
                .split_first()
                .ok_or_else(|| err_invalid("truncated jsonpath version byte"))?;
            if version != 1 {
                return Err(err_invalid("unsupported jsonpath binary version"));
            }
            rest
        } else {
            bytes
        };
        std::str::from_utf8(payload)
            .map(Self)
            .map_err(|_| err_invalid_utf8())
    }
}

#[cfg(feature = "serde_json")]
mod serde_compat {
    use std::io;

    use serde_core::{Deserialize, Serialize};

    use super::{CodecError, Decode, Format, JsonText, Oid, RawValue, err_invalid};
    use crate::types::EncodedValue;

    /// 零 DOM 泛型 `json` 解码包装：严格匹配 `Oid::JSON`，直接将协议帧字节反序列化为 `T`，跳过 `serde_json::Value` 树构造。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Json<T>(pub T);

    /// 零 DOM 泛型 `jsonb` 解码包装：严格匹配 `Oid::JSONB`，直接将协议帧字节反序列化为 `T`，跳过 `serde_json::Value` 树构造。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Jsonb<T>(pub T);

    #[inline]
    fn decode_json_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, CodecError> {
        match serde_json::from_slice(bytes) {
            Ok(val) => Ok(val),
            Err(error) => {
                if std::str::from_utf8(bytes).is_err() {
                    Err(CodecError::InvalidUtf8)
                } else {
                    Err(CodecError::Conversion(Box::new(error)))
                }
            }
        }
    }

    impl<'a, T: Deserialize<'a>> Decode<'a> for Json<T> {
        #[inline]
        fn accepts(oid: Oid, _format: Format) -> bool {
            oid == Oid::JSON
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let bytes = value.non_null(&[Oid::JSON], false)?;
            decode_json_slice(bytes).map(Self)
        }
    }

    impl<'a, T: Deserialize<'a>> Decode<'a> for Jsonb<T> {
        #[inline]
        fn accepts(oid: Oid, _format: Format) -> bool {
            oid == Oid::JSONB
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let bytes = value.non_null(&[Oid::JSONB], false)?;
            let payload = if value.format == Format::Binary {
                let (&version, rest) = bytes
                    .split_first()
                    .ok_or_else(|| err_invalid("truncated jsonb version byte"))?;
                if version != 1 {
                    return Err(err_invalid("unsupported jsonb binary version"));
                }
                rest
            } else {
                bytes
            };
            decode_json_slice(payload).map(Self)
        }
    }

    impl<'a> Decode<'a> for serde_json::Value {
        #[inline]
        fn accepts(oid: Oid, format: Format) -> bool {
            JsonText::accepts(oid, format)
        }

        #[inline]
        fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
            let bytes = value.non_null(&[Oid::JSON, Oid::JSONB], false)?;
            let payload = if value.oid == Oid::JSONB && value.format == Format::Binary {
                let (&version, rest) = bytes
                    .split_first()
                    .ok_or_else(|| err_invalid("truncated jsonb version byte"))?;
                if version != 1 {
                    return Err(err_invalid("unsupported jsonb binary version"));
                }
                rest
            } else {
                bytes
            };
            decode_json_slice(payload)
        }
    }

    struct BoundedVecWriter {
        buf: Vec<u8>,
        max_bytes: usize,
        limit_exceeded: bool,
        alloc_failed: bool,
    }

    impl BoundedVecWriter {
        #[cold]
        #[inline(never)]
        fn grow(&mut self, next: usize) -> io::Result<()> {
            let target = next
                .max(self.buf.capacity().saturating_mul(2))
                .max(64)
                .min(self.max_bytes);
            let add = target.saturating_sub(self.buf.len());
            if self.buf.try_reserve_exact(add).is_err() {
                self.alloc_failed = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            Ok(())
        }

        #[inline]
        fn append(&mut self, data: &[u8]) -> io::Result<()> {
            let Some(next) = self.buf.len().checked_add(data.len()) else {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            };
            if next > self.max_bytes {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            if next > self.buf.capacity() {
                self.grow(next)?;
            }
            self.buf.extend_from_slice(data);
            Ok(())
        }
    }

    impl io::Write for BoundedVecWriter {
        #[inline]
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.append(data)?;
            Ok(data.len())
        }

        #[inline]
        fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            self.append(data)
        }

        #[inline]
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn encode_serde_json<T: Serialize + ?Sized>(
        oid: Oid,
        prefix_version: bool,
        value: &T,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        let effective_max = max_bytes.min(usize::try_from(i32::MAX).unwrap_or(usize::MAX));
        let mut writer = BoundedVecWriter {
            buf: Vec::new(),
            max_bytes: effective_max,
            limit_exceeded: false,
            alloc_failed: false,
        };
        if effective_max == 0 {
            return Err(CodecError::Limit(if prefix_version {
                "encoded jsonb exceeds max_bytes"
            } else {
                "encoded json exceeds max_bytes"
            }));
        }
        // 使用精确预留避免 1 <= effective_max < 8 时摊还扩容超限导致 EncodedValue::from_raw 误拒。
        writer
            .buf
            .try_reserve_exact(64.min(effective_max))
            .map_err(|_| CodecError::Allocation)?;
        if prefix_version {
            writer.buf.push(1);
        }
        if let Err(err) = serde_json::to_writer(&mut writer, value) {
            if writer.limit_exceeded {
                return Err(CodecError::Limit(if prefix_version {
                    "encoded jsonb exceeds max_bytes"
                } else {
                    "encoded json exceeds max_bytes"
                }));
            }
            if writer.alloc_failed {
                return Err(CodecError::Allocation);
            }
            return Err(CodecError::Conversion(Box::new(err)));
        }
        EncodedValue::from_raw(oid, Format::Binary, Some(writer.buf), effective_max)
    }

    /// 将任意 `Serialize` 类型直接流式序列化为有界二进制 `json`（`Oid::JSON`）。
    pub fn encode_json<T: Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        encode_serde_json(Oid::JSON, false, value, max_bytes)
    }

    /// 将任意 `Serialize` 类型直接流式序列化为有界二进制 `jsonb`（`Oid::JSONB`，含版本前缀 `0x01`）。
    pub fn encode_jsonb<T: Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        encode_serde_json(Oid::JSONB, true, value, max_bytes)
    }
}

#[cfg(feature = "serde_json")]
pub use serde_compat::{Json, Jsonb, encode_json, encode_jsonb};
