//! `json`、`jsonb`、`jsonpath` 零拷贝视图与基于 `serde_json` 的零 DOM 泛型编解码。

use super::{
    CodecError, Decode, Format, Oid, Parameter, RawValue, TypedParameter, err_invalid,
    err_invalid_utf8,
};

#[inline]
fn strip_version_1<'a>(
    bytes: &'a [u8],
    truncated_msg: &'static str,
    version_msg: &'static str,
) -> Result<&'a [u8], CodecError> {
    let (&version, rest) = bytes
        .split_first()
        .ok_or_else(|| err_invalid(truncated_msg))?;
    if version != 1 {
        return Err(err_invalid(version_msg));
    }
    Ok(rest)
}

#[inline]
fn strip_jsonb_version(bytes: &[u8]) -> Result<&[u8], CodecError> {
    strip_version_1(
        bytes,
        "truncated jsonb version byte",
        "unsupported jsonb binary version",
    )
}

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

impl<'a> Decode<'a> for JsonText<'a> {
    #[inline]
    fn accepts(oid: Oid, _format: Format) -> bool {
        oid == Oid::JSON || oid == Oid::JSONB
    }

    #[inline]
    fn decode(value: RawValue<'a>) -> Result<Self, CodecError> {
        let bytes = value.non_null(&[Oid::JSON, Oid::JSONB], false)?;
        let payload = if value.oid == Oid::JSONB && value.format == Format::Binary {
            strip_jsonb_version(bytes)?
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
            strip_version_1(
                bytes,
                "truncated jsonpath version byte",
                "unsupported jsonpath binary version",
            )?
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

    use super::{
        CodecError, Decode, Format, JsonText, Oid, Parameter, RawValue, TypedParameter,
        strip_jsonb_version,
    };
    use crate::{
        Error,
        types::{EncodedValue, INLINE_ENCODED_CAP, JsonStreamPayload},
    };

    /// 零 DOM 泛型 `json` 编解码包装：严格匹配 `Oid::JSON`，直接流式序列化与反序列化 `T`，跳过 `serde_json::Value` 树构造。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Json<T>(pub T);

    impl<T> Json<T> {
        /// 将内部值流式序列化为有界二进制 `json`（`Oid::JSON`）。
        #[inline]
        pub fn encode(&self, max_bytes: usize) -> Result<EncodedValue, CodecError>
        where
            T: Serialize,
        {
            encode_json(&self.0, max_bytes)
        }

        /// 构造零堆分配流式 `Oid::JSON` 绑定参数，在编码 `Bind` 报文时直接序列化入连接发送环。
        #[must_use]
        #[inline]
        pub fn as_parameter(&self) -> Parameter<'_>
        where
            T: Serialize,
        {
            Parameter::json_stream(&self.0)
        }
    }

    impl<'a, T: Serialize> TypedParameter<'a> for &'a Json<T> {
        const DEFAULT_OID: Oid = Oid::JSON;

        #[inline]
        fn into_parameter(self) -> Parameter<'a> {
            self.as_parameter()
        }
    }

    impl<'a, T: Serialize> From<&'a Json<T>> for Parameter<'a> {
        #[inline]
        fn from(value: &'a Json<T>) -> Self {
            value.as_parameter()
        }
    }

    /// 零 DOM 泛型 `jsonb` 编解码包装：严格匹配 `Oid::JSONB`，直接流式序列化与反序列化 `T`，跳过 `serde_json::Value` 树构造。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Jsonb<T>(pub T);

    impl<T> Jsonb<T> {
        /// 将内部值流式序列化为有界二进制 `jsonb`（`Oid::JSONB`，含版本前缀 `0x01`）。
        #[inline]
        pub fn encode(&self, max_bytes: usize) -> Result<EncodedValue, CodecError>
        where
            T: Serialize,
        {
            encode_jsonb(&self.0, max_bytes)
        }

        /// 构造零堆分配流式 `Oid::JSONB` 绑定参数，在编码 `Bind` 报文时自动前置 `0x01` 并直接序列化入连接发送环。
        #[must_use]
        #[inline]
        pub fn as_parameter(&self) -> Parameter<'_>
        where
            T: Serialize,
        {
            Parameter::jsonb_stream(&self.0)
        }
    }

    impl<'a, T: Serialize> TypedParameter<'a> for &'a Jsonb<T> {
        const DEFAULT_OID: Oid = Oid::JSONB;

        #[inline]
        fn into_parameter(self) -> Parameter<'a> {
            self.as_parameter()
        }
    }

    impl<'a, T: Serialize> From<&'a Jsonb<T>> for Parameter<'a> {
        #[inline]
        fn from(value: &'a Jsonb<T>) -> Self {
            value.as_parameter()
        }
    }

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
                strip_jsonb_version(bytes)?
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
                strip_jsonb_version(bytes)?
            } else {
                bytes
            };
            decode_json_slice(payload)
        }
    }

    struct OutVecWriter<'a> {
        out: &'a mut Vec<u8>,
        start: usize,
        max_payload_bytes: usize,
        limit_exceeded: bool,
        alloc_failed: bool,
    }

    impl OutVecWriter<'_> {
        #[inline]
        fn append(&mut self, data: &[u8]) -> io::Result<()> {
            let cur = self.out.len().saturating_sub(self.start);
            let Some(next) = cur.checked_add(data.len()) else {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            };
            if next > self.max_payload_bytes {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            if data.len() > self.out.capacity().saturating_sub(self.out.len())
                && self.out.try_reserve(data.len().max(64)).is_err()
            {
                self.alloc_failed = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            self.out.extend_from_slice(data);
            Ok(())
        }
    }

    impl io::Write for OutVecWriter<'_> {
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

    struct CountingJsonWriter {
        len: usize,
        max_payload_bytes: usize,
        limit_exceeded: bool,
    }

    impl io::Write for CountingJsonWriter {
        #[inline]
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let Some(next) = self.len.checked_add(data.len()) else {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            };
            if next > self.max_payload_bytes {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            self.len = next;
            Ok(data.len())
        }

        #[inline]
        fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            let _ = self.write(data)?;
            Ok(())
        }

        #[inline]
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<T: Serialize> JsonStreamPayload for T {
        fn stream_to_vec(
            &self,
            out: &mut Vec<u8>,
            max_payload_bytes: usize,
            is_jsonb: bool,
        ) -> Result<(), Error> {
            let effective_max =
                max_payload_bytes.min(usize::try_from(i32::MAX).unwrap_or(usize::MAX));
            if (is_jsonb && effective_max < 2) || (!is_jsonb && effective_max == 0) {
                return Err(Error::Limit("frontend request exceeds max_request_len"));
            }
            let start = out.len();
            if is_jsonb {
                if out.capacity() == out.len() && out.try_reserve(64).is_err() {
                    return Err(Error::from(CodecError::Allocation));
                }
                out.push(1);
            }
            let mut writer = OutVecWriter {
                out,
                start,
                max_payload_bytes: effective_max,
                limit_exceeded: false,
                alloc_failed: false,
            };
            if let Err(err) = serde_json::to_writer(&mut writer, self) {
                let limit_exceeded = writer.limit_exceeded;
                let alloc_failed = writer.alloc_failed;
                out.truncate(start);
                if limit_exceeded {
                    return Err(Error::Limit("frontend request exceeds max_request_len"));
                }
                if alloc_failed {
                    return Err(Error::from(CodecError::Allocation));
                }
                return Err(Error::from(CodecError::Conversion(Box::new(err))));
            }
            Ok(())
        }

        fn count_bytes(&self, max_payload_bytes: usize, is_jsonb: bool) -> Result<usize, Error> {
            let effective_max =
                max_payload_bytes.min(usize::try_from(i32::MAX).unwrap_or(usize::MAX));
            let init = usize::from(is_jsonb);
            if (is_jsonb && effective_max < 2) || (!is_jsonb && effective_max == 0) {
                return Err(Error::Limit("frontend request exceeds max_request_len"));
            }
            let mut counter = CountingJsonWriter {
                len: init,
                max_payload_bytes: effective_max,
                limit_exceeded: false,
            };
            if let Err(err) = serde_json::to_writer(&mut counter, self) {
                if counter.limit_exceeded {
                    return Err(Error::Limit("frontend request exceeds max_request_len"));
                }
                return Err(Error::from(CodecError::Conversion(Box::new(err))));
            }
            Ok(counter.len)
        }
    }

    struct BoundedVecWriter {
        inline_buf: [u8; INLINE_ENCODED_CAP],
        inline_len: u8,
        spilled: bool,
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
            if !self.spilled {
                if self.buf.try_reserve_exact(target).is_err() {
                    self.alloc_failed = true;
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                if let Some(prefix) = self.inline_buf.get(..usize::from(self.inline_len)) {
                    self.buf.extend_from_slice(prefix);
                }
                self.spilled = true;
                return Ok(());
            }
            let add = target.saturating_sub(self.buf.len());
            if self.buf.try_reserve_exact(add).is_err() {
                self.alloc_failed = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            Ok(())
        }

        #[inline]
        fn append(&mut self, data: &[u8]) -> io::Result<()> {
            let cur_len = if self.spilled {
                self.buf.len()
            } else {
                usize::from(self.inline_len)
            };
            let Some(next) = cur_len.checked_add(data.len()) else {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            };
            if next > self.max_bytes {
                self.limit_exceeded = true;
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            if !self.spilled
                && next <= INLINE_ENCODED_CAP
                && let Some(dst) = self.inline_buf.get_mut(cur_len..next)
            {
                dst.copy_from_slice(data);
                self.inline_len = u8::try_from(next).unwrap_or(self.inline_len);
                return Ok(());
            }
            if !self.spilled || next > self.buf.capacity() {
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
            inline_buf: [0_u8; INLINE_ENCODED_CAP],
            inline_len: 0,
            spilled: false,
            buf: Vec::new(),
            max_bytes: effective_max,
            limit_exceeded: false,
            alloc_failed: false,
        };
        if prefix_version {
            if let Some(first) = writer.inline_buf.first_mut() {
                *first = 1;
            }
            writer.inline_len = 1;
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
        if !writer.spilled {
            return Ok(EncodedValue::from_inline(
                oid,
                Format::Binary,
                writer.inline_len,
                writer.inline_buf,
            ));
        }
        EncodedValue::from_raw(oid, Format::Binary, Some(writer.buf), effective_max)
    }

    /// 将任意 `Serialize` 类型直接流式序列化为有界二进制 `json`（`Oid::JSON`）。
    pub fn encode_json<T: Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        if max_bytes == 0 {
            return Err(CodecError::Limit("encoded json exceeds max_bytes"));
        }
        encode_serde_json(Oid::JSON, false, value, max_bytes)
    }

    /// 将任意 `Serialize` 类型直接流式序列化为有界二进制 `jsonb`（`Oid::JSONB`，含版本前缀 `0x01`）。
    pub fn encode_jsonb<T: Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<EncodedValue, CodecError> {
        if max_bytes < 2 {
            return Err(CodecError::Limit("encoded jsonb exceeds max_bytes"));
        }
        encode_serde_json(Oid::JSONB, true, value, max_bytes)
    }
}

#[cfg(feature = "serde_json")]
pub use serde_compat::{Json, Jsonb, encode_json, encode_jsonb};
