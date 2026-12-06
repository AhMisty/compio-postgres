//! 线协议 3.2 帧解析/编码与 PostgreSQL 19 完整数据类型编解码契约测试。
#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "集成测试断言允许直接解包与索引"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use compio_postgres::{
    Error,
    protocol::{
        Authentication, BackendMessage, CommandTag, Frame, FrameParse, MAX_CANCEL_KEY_LEN,
        MIN_CANCEL_KEY_LEN, PROTOCOL_VERSION, ProtocolError, encode_cancel, encode_copy_data_batch,
        encode_describe_portal, encode_flush, encode_sasl_initial, encode_startup, parse_backend,
        parse_command_tag, parse_frame,
    },
    types::{
        ArrayDimension, ArrayLayout, ArrayView, BitString, CodecError, CompositeLayout,
        CompositeView, Decode, Format, JsonPath, JsonText, MacAddress, MacAddress8,
        MultiRangeLayout, MultiRangeView, Network, NumericSign, NumericView, Oid, Oid8, Parameter,
        PgDate, PgInterval, PgLsn, PgMoney, PgTime, PgTimeTz, PgTimestamp, PgTimestampTz,
        RangeLayout, RangeValue, RangeView, RawValue, RecordView, RegClass, RegCollation,
        RegConfig, RegDatabase, RegDictionary, RegNamespace, RegOper, RegOperator, RegProc,
        RegProcedure, RegRole, RegType, Tid, TsQuery, TsVector, Uuid, Xid8, encode_array,
        encode_bits, encode_composite, encode_multirange, encode_numeric_str, encode_range,
        encode_scaled_numeric,
    },
};

#[test]
fn debug_omits_wire_payloads_and_connection_credentials() {
    use compio_postgres::{
        AuthenticationPolicy, ConnectionOptions, CopyDataBuffer, Notification, PrepareSpec,
        ResultFormats, TcpConfig, TcpOptions,
    };

    const PRIVATE: &str = "fixture-private-value";
    let bytes = PRIVATE.as_bytes();
    let check = |value: &dyn std::fmt::Debug| {
        let debug = format!("{value:?}");
        assert!(!debug.contains(PRIVATE));
        assert!(!debug.contains("102, 105, 120, 116, 117, 114, 101"));
    };
    let mut key_body = 42_i32.to_be_bytes().to_vec();
    key_body.extend_from_slice(bytes);
    let mut packet = vec![b'K'];
    packet.extend_from_slice(&u32::try_from(4 + key_body.len()).unwrap().to_be_bytes());
    packet.extend_from_slice(&key_body);
    let parsed = parse_frame(&packet, 128).unwrap();
    check(&parsed);
    let FrameParse::Complete { frame, .. } = parsed else {
        panic!("需要完整帧")
    };
    check(&frame);
    check(&parse_backend(frame).unwrap());
    let fields = format!("M{PRIVATE}\0\0");
    let BackendMessage::ErrorResponse(error) = parse_backend(Frame {
        tag: b'E',
        payload: fields.as_bytes(),
    })
    .unwrap() else {
        panic!("需要诊断帧")
    };
    assert_eq!(error.field(b'M'), Some(PRIVATE));
    check(&error);
    check(&error.fields());
    let mut data = vec![0, 1];
    data.extend_from_slice(&i32::try_from(bytes.len()).unwrap().to_be_bytes());
    data.extend_from_slice(bytes);
    let BackendMessage::DataRow(row) = parse_backend(Frame {
        tag: b'D',
        payload: &data,
    })
    .unwrap() else {
        panic!("需要数据行")
    };
    check(&row);
    check(&row.iter());
    for response in [
        BackendMessage::Authentication(Authentication::SaslContinue(bytes)),
        BackendMessage::Authentication(Authentication::SaslFinal(bytes)),
        BackendMessage::Authentication(Authentication::GssContinue(bytes)),
        BackendMessage::CopyData(bytes),
        BackendMessage::NotificationResponse {
            process_id: 42,
            channel: PRIVATE,
            payload: PRIVATE,
        },
        BackendMessage::ParameterStatus {
            name: "application_name",
            value: PRIVATE,
        },
    ] {
        check(&response);
    }
    let mut upload = CopyDataBuffer::new(bytes.len()).unwrap();
    upload.extend_from_slice(bytes).unwrap();
    check(&upload);
    check(&Notification {
        process_id: 42,
        channel: PRIVATE.into(),
        payload: PRIVATE.into(),
    });
    check(&PrepareSpec {
        sql: PRIVATE,
        param_types: &[],
        result_formats: ResultFormats::TEXT,
    });
    let options =
        ConnectionOptions::internet_service().with_startup_parameter("application_name", PRIVATE);
    let auth =
        AuthenticationPolicy::oauth_bearer_with_endpoint(PRIVATE, Some(PRIVATE.into()), None);
    check(&options);
    check(&auth);
    let cfg = TcpConfig::new(
        "192.0.2.1:5432".parse().unwrap(),
        PRIVATE,
        PRIVATE,
        auth,
        TcpOptions::low_latency(),
        options,
    );
    check(&cfg);
    assert!(!format!("{cfg:?}").contains("192.0.2.1"));
    check(&Error::Io(std::io::Error::other(PRIVATE)));
    check(&Error::Codec(Box::new(CodecError::Conversion(
        std::io::Error::other(PRIVATE).into(),
    ))));
}

#[test]
fn wire_3_2_protocol_encoding_and_parsing_contracts() {
    assert_eq!(PROTOCOL_VERSION, 0x0003_0002, "协议版本必须锁定 3.2");

    // Startup 报文编码验证。
    let mut startup = Vec::new();
    encode_startup(&mut startup, "alice", "app", &[("application_name", "svc")]).unwrap();
    let total_len = usize::try_from(u32::from_be_bytes(startup[0..4].try_into().unwrap())).unwrap();
    assert_eq!(total_len, startup.len(), "Startup 长度字段必须匹配总字节数");
    assert_eq!(
        u32::from_be_bytes(startup[4..8].try_into().unwrap()),
        PROTOCOL_VERSION
    );

    // 变长 CancelRequest（4..=256 字节密钥）边界校验。
    let mut cancel = Vec::new();
    encode_cancel(&mut cancel, 1234, &[0xAB; MIN_CANCEL_KEY_LEN]).unwrap();
    assert_eq!(cancel.len(), 12 + MIN_CANCEL_KEY_LEN);
    cancel.clear();
    encode_cancel(&mut cancel, 1234, &[0xCD; MAX_CANCEL_KEY_LEN]).unwrap();
    assert_eq!(cancel.len(), 12 + MAX_CANCEL_KEY_LEN);
    assert!(
        matches!(
            encode_cancel(&mut cancel, 1, &[0_u8; 3]),
            Err(Error::InvalidInput(_))
        ),
        "低于 4 字节的取消密钥必须被拒绝"
    );
    assert!(
        matches!(
            encode_cancel(&mut cancel, 1, &[0_u8; 257]),
            Err(Error::InvalidInput(_))
        ),
        "超过 256 字节的取消密钥必须被拒绝"
    );

    // SASLInitialResponse 空载荷应编码为 -1（None）而非 0（Some(&[])）。
    let mut sasl_none = Vec::new();
    encode_sasl_initial(&mut sasl_none, "OAUTHBEARER", None, 128).unwrap();
    assert_eq!(
        &sasl_none[sasl_none.len() - 4..],
        &(-1_i32).to_be_bytes(),
        "SASL 无初始载荷必须写出 -1"
    );
    let mut sasl_empty = Vec::new();
    encode_sasl_initial(&mut sasl_empty, "OAUTHBEARER", Some(&[]), 128).unwrap();
    assert_eq!(
        &sasl_empty[sasl_empty.len() - 4..],
        &0_i32.to_be_bytes(),
        "SASL 空切片载荷必须写出 0"
    );

    // Flush 与 Describe('P') 报文编码。
    let mut flush = Vec::new();
    encode_flush(&mut flush, 128).unwrap();
    assert_eq!(flush, b"H\0\0\0\x04");

    let mut desc_p = Vec::new();
    encode_describe_portal(&mut desc_p, "p1", 128).unwrap();
    assert_eq!(desc_p, b"D\0\0\0\x08Pp1\0");

    // 零拷贝 encode_copy_data_batch 与超限拒绝。
    let mut copy_buf = Vec::new();
    let chunks: &[&[u8]] = &[b"hello", b"", b"world!"];
    let written = encode_copy_data_batch(&mut copy_buf, chunks, 64).unwrap();
    assert_eq!(
        written, 11,
        "返回值必须等于跳过空分片后的载荷字节总数 (5 + 6)"
    );
    assert_eq!(
        copy_buf.len(),
        21,
        "线协议输出缓冲必须包含两个 5 字节帧头与 11 字节载荷"
    );
    assert!(
        matches!(
            encode_copy_data_batch(&mut copy_buf, &[b"123456"], 8),
            Err(Error::Limit(_))
        ),
        "超过 max_packet_bytes 的 CopyData 批必须前置拒绝"
    );
}

#[test]
fn startup_and_copy_encode_each_borrowed_input_once() {
    struct ChangingText<'a> {
        first: &'a str,
        seen: std::cell::Cell<bool>,
    }

    impl<'a> ChangingText<'a> {
        fn new(first: &'a str) -> Self {
            Self {
                first,
                seen: std::cell::Cell::new(false),
            }
        }
    }

    impl AsRef<str> for ChangingText<'_> {
        fn as_ref(&self) -> &str {
            if self.seen.replace(true) {
                "second reading"
            } else {
                self.first
            }
        }
    }
    impl AsRef<[u8]> for ChangingText<'_> {
        fn as_ref(&self) -> &[u8] {
            AsRef::<str>::as_ref(self).as_bytes()
        }
    }

    let mut expected = vec![42];
    encode_startup(&mut expected, "u", "d", &[("a", "one"), ("b", "two")]).unwrap();
    let mut encoded = vec![42];
    let extra = [
        (ChangingText::new("a"), ChangingText::new("one")),
        (ChangingText::new("b"), ChangingText::new("two")),
    ];
    encode_startup(&mut encoded, "u", "d", &extra).unwrap();
    assert_eq!(encoded, expected);
    let original = encoded.clone();
    assert!(encode_startup(&mut encoded, "u", "d", &[("a", "1"), ("a", "2")]).is_err());
    assert_eq!(encoded, original);

    let mut copy = vec![42];
    assert_eq!(
        encode_copy_data_batch(&mut copy, &[ChangingText::new("x")], 7).unwrap(),
        1
    );
    assert_eq!(copy, b"*d\0\0\0\x05x");
    let original = copy.clone();
    assert!(encode_copy_data_batch(&mut copy, &[b"x", b"y"], original.len() + 6).is_err());
    assert_eq!(copy, original);
}

#[test]
fn backend_auth_variants_and_command_tags_complete() {
    // KerberosV5 (2) / GSS (7) / SSPI (9) 应精确识别为对应认证变体而非 InvalidAuthenticationCode。
    for (code, expected) in [
        (2_u32, Authentication::KerberosV5),
        (7_u32, Authentication::Gss),
        (9_u32, Authentication::Sspi),
    ] {
        let payload = code.to_be_bytes();
        let msg = parse_backend(Frame {
            tag: b'R',
            payload: &payload,
        })
        .unwrap();
        assert_eq!(
            msg,
            BackendMessage::Authentication(expected),
            "认证码 {code} 应解析为 {expected:?}"
        );
    }
    let bad = 999_u32.to_be_bytes();
    assert!(
        matches!(
            parse_backend(Frame {
                tag: b'R',
                payload: &bad
            }),
            Err(ProtocolError::InvalidAuthenticationCode(999))
        ),
        "未知认证码必须返回 InvalidAuthenticationCode"
    );

    // CommandTag 覆盖 START TRANSACTION 与非零 INSERT OID。
    assert_eq!(
        parse_command_tag("START TRANSACTION").unwrap(),
        CommandTag::Begin
    );
    assert_eq!(
        parse_command_tag("INSERT 42 7").unwrap(),
        CommandTag::Insert { oid: 42, rows: 7 }
    );
    assert_eq!(
        parse_command_tag("INSERT 0 0").unwrap(),
        CommandTag::Insert { oid: 0, rows: 0 }
    );
    assert_eq!(
        parse_command_tag("SELECT 12").unwrap(),
        CommandTag::Select(12)
    );
    assert_eq!(parse_command_tag("MERGE 5").unwrap(), CommandTag::Merge(5));
    assert_eq!(parse_command_tag("COPY 99").unwrap(), CommandTag::Copy(99));

    // parse_frame 边界检查。
    assert!(matches!(
        parse_frame(b"Z\0\0", 64),
        Ok(FrameParse::Incomplete)
    ));
    assert!(matches!(
        parse_frame(b"Z\0\0\0\x03", 64),
        Err(ProtocolError::InvalidFrameLength(3))
    ));
}

#[test]
fn xml_strings_bind_using_the_session_encoding() {
    let xml = r#"<?xml version="1.0" encoding="ISO-8859-1"?><name>café</name>"#;
    let param = Parameter::xml(xml);
    let raw = param.try_raw_value().unwrap();
    assert_eq!((raw.oid, raw.format), (Oid::XML, Format::Text));
    assert_eq!(raw.decode::<&str>().unwrap(), xml);
}

#[test]
fn pg19_oids_reg_types_xid8_oid8_and_fulltext_codecs() {
    // Oid8 与 Xid8 二进制与文本往返。
    let oid8_raw = RawValue {
        oid: Oid::OID8,
        format: Format::Binary,
        bytes: Some(&0x0102_0304_0506_0708_u64.to_be_bytes()),
    };
    assert_eq!(Oid8::decode(oid8_raw).unwrap(), Oid8(0x0102_0304_0506_0708));

    let xid8_raw = RawValue {
        oid: Oid::XID8,
        format: Format::Text,
        bytes: Some(b"9876543210123"),
    };
    assert_eq!(Xid8::decode(xid8_raw).unwrap(), Xid8(9_876_543_210_123));

    fn check_reg<R>(value: R, expected: Oid)
    where
        R: for<'a> Decode<'a>
            + for<'a> compio_postgres::types::TypedParameter<'a>
            + std::fmt::Debug
            + PartialEq
            + Copy,
    {
        let param = value.into_parameter();
        let raw = param.try_raw_value().unwrap();
        assert_eq!((raw.oid, raw.format), (expected, Format::Binary));
        assert_eq!(R::decode(raw).unwrap(), value);
        assert!(matches!(
            R::decode(RawValue {
                oid: Oid::FLOAT4,
                ..raw
            }),
            Err(CodecError::WrongType { .. })
        ));
        let null = Parameter::from(None::<R>);
        assert_eq!(null.oid(), expected);
        assert_eq!(
            null.try_raw_value().unwrap().decode::<Option<R>>().unwrap(),
            None
        );
    }
    check_reg(RegProc(1), Oid::REGPROC);
    check_reg(RegProcedure(2), Oid::REGPROCEDURE);
    check_reg(RegOper(3), Oid::REGOPER);
    check_reg(RegOperator(4), Oid::REGOPERATOR);
    check_reg(RegClass(5), Oid::REGCLASS);
    check_reg(RegType(6), Oid::REGTYPE);
    check_reg(RegConfig(7), Oid::REGCONFIG);
    check_reg(RegDictionary(8), Oid::REGDICTIONARY);
    check_reg(RegNamespace(9), Oid::REGNAMESPACE);
    check_reg(RegRole(10), Oid::REGROLE);
    check_reg(RegCollation(11), Oid::REGCOLLATION);
    check_reg(RegDatabase(12), Oid::REGDATABASE);

    // TsVector 二进制与文本解析。
    let mut tsv_bin = Vec::new();
    tsv_bin.extend_from_slice(&2_u32.to_be_bytes());
    tsv_bin.extend_from_slice(b"cat\0");
    tsv_bin.extend_from_slice(&2_u16.to_be_bytes());
    tsv_bin.extend_from_slice(&((1_u16 << 14) | 3).to_be_bytes()); // 位置 3，权重 C
    tsv_bin.extend_from_slice(&((3_u16 << 14) | 9).to_be_bytes()); // 位置 9，权重 A
    tsv_bin.extend_from_slice(b"dog\0");
    tsv_bin.extend_from_slice(&0_u16.to_be_bytes());
    let tsv = TsVector::decode(RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(&tsv_bin),
    })
    .unwrap();
    let lexemes: Vec<_> = tsv.binary_lexemes().unwrap().collect();
    assert_eq!(lexemes.len(), 2);
    assert_eq!(lexemes[0].word(), "cat");
    assert_eq!(
        lexemes[0].positions().collect::<Vec<_>>(),
        vec![(3, 'C'), (9, 'A')]
    );
    assert_eq!(lexemes[1].word(), "dog");

    // TsQuery 二进制（QI_OPR OP_AND + 2x QI_VAL）校验。
    let mut tsq_bin = Vec::new();
    tsq_bin.extend_from_slice(&3_u32.to_be_bytes());
    tsq_bin.extend_from_slice(&[2, 2]); // 操作符节点 QI_OPR，运算为 OP_AND
    tsq_bin.extend_from_slice(&[1, 0, 0]);
    tsq_bin.extend_from_slice(b"cat\0");
    tsq_bin.extend_from_slice(&[1, 0, 1]);
    tsq_bin.extend_from_slice(b"dog\0");
    let tsq = TsQuery::decode(RawValue {
        oid: Oid::TSQUERY,
        format: Format::Binary,
        bytes: Some(&tsq_bin),
    })
    .unwrap();
    let TsQuery::Binary(tree) = tsq else {
        panic!("预期二进制查询树");
    };
    assert_eq!(tree.item_count(), 3);
    assert_eq!(tree.as_bytes(), tsq_bin);
    assert_eq!(tree.as_bytes().as_ptr(), tsq_bin.as_ptr());
}

#[test]
fn requested_column_format_reports_unconfigured_index() {
    use compio_postgres::ResultFormats;

    assert_eq!(
        ResultFormats::BINARY.format_for(usize::MAX),
        Some(Format::Binary)
    );
    let formats = ResultFormats::Columns(Box::new([Format::Text, Format::Binary]));
    assert_eq!(formats.format_for(1), Some(Format::Binary));
    assert_eq!(formats.format_for(2), None);
}

#[test]
fn text_search_binary_views_validate_positions_and_tree_arity() {
    let vector = |positions: &[u16]| {
        let mut bytes = b"\0\0\0\x01x\0".to_vec();
        bytes.extend_from_slice(&u16::try_from(positions.len()).unwrap().to_be_bytes());
        for position in positions {
            bytes.extend_from_slice(&position.to_be_bytes());
        }
        TsVector::decode(RawValue {
            oid: Oid::TSVECTOR,
            format: Format::Binary,
            bytes: Some(&bytes),
        })
        .is_ok()
    };
    assert!(vector(&[0xc001, 0x3fff]));
    assert!(vector(&(1..=256).collect::<Vec<_>>()));
    assert!(!vector(&(1..=257).collect::<Vec<_>>()));
    for positions in [&[0][..], &[0xc001, 1], &[2, 1]] {
        assert!(!vector(positions));
    }

    let word = b"\x01\x0f\x01a\0".as_slice();
    let negation = b"\x02\x01".as_slice();
    let and = b"\x02\x02".as_slice();
    let query = |items: &[&[u8]]| {
        let mut bytes = u32::try_from(items.len()).unwrap().to_be_bytes().to_vec();
        for item in items {
            bytes.extend_from_slice(item);
        }
        TsQuery::decode(RawValue {
            oid: Oid::TSQUERY,
            format: Format::Binary,
            bytes: Some(&bytes),
        })
        .is_ok()
    };
    assert!(query(&[]));
    assert!(query(&[negation, and, word, negation, word]));
    assert!(query(&[b"\x02\x04\x40\0", word, word]));
    for items in [
        &[and, word][..],
        &[word, word],
        &[negation],
        &[b"\x02\x04\x40\x01", word, word],
        &[b"\x01\x10\0a\0"],
        &[b"\x01\0\x02a\0"],
        &[b"\x01\0\0\0"],
    ] {
        assert!(!query(items));
    }
}

#[test]
fn numeric_single_pass_display_and_string_encoding() {
    // 正数、负数、前导零小数与特殊值往返验证。
    let cases = [
        ("0", "0"),
        ("0.00", "0.00"),
        ("12345678.9012", "12345678.9012"),
        ("-0.000045", "-0.000045"),
        ("NaN", "NaN"),
        ("Infinity", "Infinity"),
        ("-Infinity", "-Infinity"),
    ];
    for (input, expected_display) in cases {
        let encoded = encode_numeric_str(input, 128).unwrap();
        let view = NumericView::decode(encoded.raw_value()).unwrap();
        assert_eq!(
            view.to_string(),
            expected_display,
            "numeric Display 必须精确匹配输入 {input}"
        );
    }

    // 数位级编码与外部非规范载荷均按 PostgreSQL 的规则去除首尾零组，零保留显示精度。
    for (input, expected, sign, weight, scale, digits) in [
        (
            &[0, 3, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0][..],
            "1.00",
            NumericSign::Positive,
            1,
            2,
            &[0, 1, 0][..],
        ),
        (
            &[0, 1, 0, 8, 0x40, 0, 0, 2, 0, 0][..],
            "0.00",
            NumericSign::Negative,
            8,
            2,
            &[0][..],
        ),
    ] {
        let canonical = encode_numeric_str(expected, 32).unwrap();
        let by_groups =
            compio_postgres::types::encode_numeric(sign, weight, scale, digits, 32).unwrap();
        assert_eq!(by_groups.as_bytes(), canonical.as_bytes());
        let parsed = NumericView::decode(RawValue {
            oid: Oid::NUMERIC,
            format: Format::Binary,
            bytes: Some(input),
        })
        .unwrap();
        assert_eq!(parsed, NumericView::decode(canonical.raw_value()).unwrap());
        assert_eq!(parsed.to_string(), expected);
    }

    // 单遍 to_scaled_i128：验证精确转换、舍入错误优先于溢出错误。
    let money = encode_scaled_numeric(123_456, 2, 64).unwrap();
    let view = NumericView::decode(money.raw_value()).unwrap();
    assert_eq!(
        (view.sign(), view.weight(), view.scale()),
        (NumericSign::Positive, 0, 2)
    );
    assert_eq!(view.to_scaled_i128(2).unwrap(), 123_456);
    assert_eq!(view.to_scaled_i128(4).unwrap(), 12_345_600);
    assert!(
        matches!(view.to_scaled_i128(1), Err(CodecError::Invalid(_))),
        "需要舍入时必须返回 Invalid"
    );

    // 超大数同时带多余小数位：舍入检查优先于溢出检查。
    let huge_with_frac =
        encode_numeric_str("9999999999999999999999999999999999999999.5", 256).unwrap();
    let huge_view = NumericView::decode(huge_with_frac.raw_value()).unwrap();
    assert!(
        matches!(huge_view.to_scaled_i128(0), Err(CodecError::Invalid(_))),
        "溢出且需舍入时仍应返回舍入错误而非溢出"
    );
    let huge_int = encode_numeric_str("9999999999999999999999999999999999999999", 256).unwrap();
    let huge_int_view = NumericView::decode(huge_int.raw_value()).unwrap();
    assert!(
        matches!(huge_int_view.to_scaled_i128(0), Err(CodecError::Limit(_))),
        "无舍入但超出 i128 范围时应返回 Limit"
    );

    // 八字节头加 60 组双字节数位恰好占满栈缓冲；再添一组须刷出首块并保留尾块。
    let exact_128 = format!("{}.{}", "1234".repeat(30), "5678".repeat(30));
    let enc_128 = encode_numeric_str(&exact_128, 512).unwrap();
    assert_eq!(enc_128.as_bytes().unwrap().len(), 128);
    assert_eq!(
        NumericView::decode(enc_128.raw_value())
            .unwrap()
            .to_string(),
        exact_128
    );

    let over_128 = format!("-{}.{}", "9876".repeat(30), "0123".repeat(31));
    let enc_over = encode_numeric_str(&over_128, 1024).unwrap();
    assert_eq!(enc_over.as_bytes().unwrap().len(), 130);
    assert_eq!(
        NumericView::decode(enc_over.raw_value())
            .unwrap()
            .to_string(),
        over_128
    );
}

#[test]
fn bytea_text_hex_escape_and_uuid_lut_contracts() {
    // hex 格式大小写混合往返与错误校验。
    let hex_ok = Vec::<u8>::decode(RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(b"\\x00aAbBfF19"),
    })
    .unwrap();
    assert_eq!(hex_ok, vec![0x00, 0xAA, 0xBB, 0xFF, 0x19]);

    assert!(matches!(
        Vec::<u8>::decode(RawValue {
            oid: Oid::BYTEA,
            format: Format::Text,
            bytes: Some(b"\\xabc"),
        }),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        Vec::<u8>::decode(RawValue {
            oid: Oid::BYTEA,
            format: Format::Text,
            bytes: Some(b"\\x0g"),
        }),
        Err(CodecError::Invalid(_))
    ));

    // escape 格式单次精确分配解码与边界/非法转义拒绝。
    let esc_ok = Vec::<u8>::decode(RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(br"hi\\\000\377!"),
    })
    .unwrap();
    assert_eq!(esc_ok, vec![b'h', b'i', b'\\', 0x00, 0xFF, b'!']);

    for bad in [b"\\".as_slice(), b"\\12", b"\\400", b"\\08a"] {
        assert!(
            matches!(
                Vec::<u8>::decode(RawValue {
                    oid: Oid::BYTEA,
                    format: Format::Text,
                    bytes: Some(bad),
                }),
                Err(CodecError::Invalid(_))
            ),
            "非法 escape bytea 序列必须返回 Invalid"
        );
    }

    // UUID 查找表解析往返与非法字符拒绝。
    let parsed: Uuid = "{01234567-89ab-cdef-ABCD-EF0123456789}".parse().unwrap();
    assert_eq!(parsed.to_string(), "01234567-89ab-cdef-abcd-ef0123456789");
    assert!(
        "01234567-89ab-cdef-ABCD-EF012345678z"
            .parse::<Uuid>()
            .is_err()
    );
}

#[test]
fn uuid_accepts_optional_separators_only_between_groups_of_four_digits() {
    let compact = "0123456789abcdef0123456789abcdef";
    let expected = compact.parse::<Uuid>().unwrap();
    for valid in [
        "0123-4567-89ab-cdef-0123-4567-89ab-cdef",
        "{01234567-89abcdef-01234567-89abcdef}",
        "{0123456789abcdef0123456789abcdef}",
    ] {
        assert_eq!(valid.parse::<Uuid>().unwrap(), expected);
    }
    for invalid in [
        format!("-{compact}"),
        format!("{compact}-"),
        format!("{{{compact}-}}"),
        "01-23456789abcdef0123456789abcdef".into(),
        "0123--456789abcdef0123456789abcdef".into(),
    ] {
        assert!(invalid.parse::<Uuid>().is_err());
        let raw = RawValue {
            oid: Oid::UUID,
            format: Format::Text,
            bytes: Some(invalid.as_bytes()),
        };
        assert!(matches!(Uuid::decode(raw), Err(CodecError::Invalid(_))));
    }
}

#[test]
fn nullable_decoder_distinguishes_supported_formats_and_null_without_a_payload() {
    type Borrowed<'a> = Option<&'a [u8]>;
    let text = RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(b"\\x41"),
    };
    assert!(!Borrowed::accepts(Oid::BYTEA, Format::Text));
    assert!(Borrowed::accepts(Oid::BYTEA, Format::Binary));
    assert!(matches!(
        Borrowed::decode(text),
        Err(CodecError::WrongType { .. })
    ));
    assert_eq!(
        Borrowed::decode(RawValue {
            bytes: None,
            ..text
        })
        .unwrap(),
        None
    );
    assert!(matches!(
        Borrowed::decode(RawValue {
            oid: Oid::INT4,
            bytes: None,
            ..text
        }),
        Err(CodecError::WrongType { .. })
    ));
}

#[test]
fn containers_arrays_record_ipaddr_null_and_option_params() {
    // Option<IpAddr> 在收到 CIDR NULL 时必须返回 WrongType 而非 Ok(None)。
    let cidr_null = RawValue {
        oid: Oid::CIDR,
        format: Format::Binary,
        bytes: None,
    };
    assert!(
        matches!(
            Option::<IpAddr>::decode(cidr_null),
            Err(CodecError::WrongType { oid: Oid::CIDR, .. })
        ),
        "CIDR NULL 不可被 Option<IpAddr> 静默接受"
    );
    let inet_null = RawValue {
        oid: Oid::INET,
        format: Format::Binary,
        bytes: None,
    };
    assert_eq!(Option::<IpAddr>::decode(inet_null).unwrap(), None);

    // IpAddr 仅接受主机掩码 (/32 / /128)，子网掩码必须拒绝并改走 Network。
    let v4_net = Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32, false).unwrap();
    let p_net: Parameter<'_> = v4_net.into();
    assert_eq!(
        IpAddr::decode(p_net.try_raw_value().unwrap()).unwrap(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );
    let p_v6: Parameter<'_> = IpAddr::V6(Ipv6Addr::LOCALHOST).into();
    assert_eq!(
        IpAddr::decode(p_v6.try_raw_value().unwrap()).unwrap(),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    let v4_subnet = Network::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24, false).unwrap();
    let p_v4_sub: Parameter<'_> = v4_subnet.into();
    assert!(matches!(
        IpAddr::decode(p_v4_sub.try_raw_value().unwrap()),
        Err(CodecError::Invalid(_))
    ));
    let v6_subnet = Network::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 64, false).unwrap();
    let p_v6_sub: Parameter<'_> = v6_subnet.into();
    assert!(matches!(
        IpAddr::decode(p_v6_sub.try_raw_value().unwrap()),
        Err(CodecError::Invalid(_))
    ));

    // ndim > 0 且存在维度长度 0 的非规范数组必须被拒绝。
    let mut bad_arr = Vec::new();
    bad_arr.extend_from_slice(&1_i32.to_be_bytes()); // 一维数组
    bad_arr.extend_from_slice(&0_i32.to_be_bytes()); // 元素不含 NULL
    bad_arr.extend_from_slice(&Oid::INT4.0.to_be_bytes());
    bad_arr.extend_from_slice(&0_i32.to_be_bytes()); // 维度长度 = 0（非法）
    bad_arr.extend_from_slice(&1_i32.to_be_bytes()); // 下界为 1
    assert!(
        matches!(
            ArrayView::parse(
                ArrayLayout::INT4,
                RawValue {
                    oid: Oid::INT4_ARRAY,
                    format: Format::Binary,
                    bytes: Some(&bad_arr),
                }
            ),
            Err(CodecError::Invalid(_))
        ),
        "ndim > 0 且 dim == 0 的数组载荷必须被拒绝"
    );

    // 常规多维数组 + 匿名 RecordView + CompositeView + RangeView + MultiRangeView。
    let arr_enc = encode_array(
        ArrayLayout::INT4,
        &[ArrayDimension {
            len: 3,
            lower_bound: 1,
        }],
        &[
            Parameter::from(10_i32),
            Parameter::from(None::<i32>),
            Parameter::from(30_i32),
        ],
        1024,
    )
    .unwrap();
    let arr_view = ArrayView::parse(ArrayLayout::INT4, arr_enc.raw_value()).unwrap();
    assert_eq!(arr_view.len(), 3);
    assert!(arr_view.has_null());
    let vals: Vec<Option<i32>> = arr_view.values().map(|v| v.decode().unwrap()).collect();
    assert_eq!(vals, vec![Some(10), None, Some(30)]);

    // 匿名 record (OID 2249) 解码。
    let layout = CompositeLayout {
        oid: Oid::RECORD,
        field_oids: &[Oid::INT4, Oid::TEXT],
    };
    let comp_enc = encode_composite(
        layout,
        &[Parameter::from(7_i32), Parameter::from("ok")],
        1024,
    )
    .unwrap();
    let rec = RecordView::decode(comp_enc.raw_value()).unwrap();
    assert_eq!(rec.len(), 2);
    let rec_fields: Vec<_> = rec.fields().collect();
    assert_eq!(rec_fields[0].decode::<i32>().unwrap(), 7);
    assert_eq!(rec_fields[1].decode::<&str>().unwrap(), "ok");

    let comp_view = CompositeView::parse(layout, comp_enc.raw_value()).unwrap();
    assert_eq!(comp_view.len(), 2);
    let comp_fields: Vec<_> = comp_view.fields().collect();
    assert_eq!(comp_fields[0].decode::<i32>().unwrap(), 7);
    assert_eq!(comp_fields[1].decode::<&str>().unwrap(), "ok");

    // CompositeView 单遍校验：字段 OID 不匹配、字段数量不匹配与尾部多余字节必须拒绝。
    let wrong_oid_layout = CompositeLayout {
        oid: Oid::RECORD,
        field_oids: &[Oid::INT8, Oid::TEXT],
    };
    assert!(matches!(
        CompositeView::parse(wrong_oid_layout, comp_enc.raw_value()),
        Err(CodecError::WrongType { oid: Oid::INT4, .. })
    ));
    let wrong_count_layout = CompositeLayout {
        oid: Oid::RECORD,
        field_oids: &[Oid::INT4],
    };
    assert!(matches!(
        CompositeView::parse(wrong_count_layout, comp_enc.raw_value()),
        Err(CodecError::Invalid(_))
    ));
    let mut with_trailing = comp_enc.raw_value().bytes.unwrap().to_vec();
    with_trailing.push(0);
    assert!(matches!(
        CompositeView::parse(
            layout,
            RawValue {
                oid: Oid::RECORD,
                format: Format::Binary,
                bytes: Some(&with_trailing),
            }
        ),
        Err(CodecError::Invalid(_))
    ));

    // 范围与多范围类型（校验具体边界值解码与多区间迭代）。
    let r_val = RangeValue::Bounded {
        lower: std::ops::Bound::Included(Parameter::from(1_i32)),
        upper: std::ops::Bound::Excluded(Parameter::from(10_i32)),
    };
    let r1 = encode_range(RangeLayout::INT4RANGE, &r_val, 256).unwrap();
    let rv = RangeView::parse(RangeLayout::INT4RANGE, r1.raw_value()).unwrap();
    let RangeValue::Bounded {
        lower: std::ops::Bound::Included(lo),
        upper: std::ops::Bound::Excluded(hi),
    } = rv.value()
    else {
        panic!("预期有界 RangeView");
    };
    assert_eq!(lo.decode::<i32>().unwrap(), 1);
    assert_eq!(hi.decode::<i32>().unwrap(), 10);
    let mr = encode_multirange(MultiRangeLayout::INT4MULTIRANGE, &[r_val], 512).unwrap();
    let mrv = MultiRangeView::parse(MultiRangeLayout::INT4MULTIRANGE, mr.raw_value()).unwrap();
    assert_eq!(mrv.len(), 1);
    let items: Vec<_> = mrv.values().collect();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], rv);

    // From<Option<T>>、1D 零中间分配切片参数、基础标量与时间类型。
    let p_none_i64: Parameter<'_> = Option::<i64>::None.into();
    assert_eq!(p_none_i64.oid(), Oid::INT8);
    assert!(p_none_i64.is_null());

    let p_slice: Parameter<'_> = Parameter::int4_array(&[1, 2, 3]);
    assert_eq!(p_slice.oid(), Oid::INT4_ARRAY);
    let p_texts: Parameter<'_> = Parameter::text_array(&["a", "b"]);
    assert_eq!(p_texts.oid(), Oid::TEXT_ARRAY);

    let bits = encode_bits(Oid::VARBIT, 5, &[0b1011_0000], 64).unwrap();
    let bv = BitString::decode(bits.raw_value()).unwrap();
    assert_eq!(bv.bit_len(), 5);
    assert_eq!(bv.as_bytes(), &[0b1011_0000]);
    assert_eq!(BitString::new(5, bv.as_bytes()).unwrap(), bv);
    assert_eq!(BitString::new(0, &[]).unwrap().bit_len(), 0);
    assert!(BitString::new(9, &[0]).is_err());
    assert!(BitString::new(3, &[0b1110_0001]).is_err());

    // 标量、网络、时间、JSON 文本及 Option<时间> 参数的完整编解码与范围校验往返。
    let mac = MacAddress([1, 2, 3, 4, 5, 6]);
    assert_eq!(
        MacAddress::decode(Parameter::from(mac).try_raw_value().unwrap()).unwrap(),
        mac
    );
    let mac8 = MacAddress8([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        MacAddress8::decode(Parameter::from(mac8).try_raw_value().unwrap()).unwrap(),
        mac8
    );
    let money = PgMoney(1999);
    assert_eq!(
        PgMoney::decode(Parameter::from(money).try_raw_value().unwrap()).unwrap(),
        money
    );
    let lsn = PgLsn(0x16B3_74D8);
    assert_eq!(
        PgLsn::decode(Parameter::from(lsn).try_raw_value().unwrap()).unwrap(),
        lsn
    );
    let tid = Tid {
        block: 1,
        offset: 2,
    };
    assert_eq!(
        Tid::decode(Parameter::from(tid).try_raw_value().unwrap()).unwrap(),
        tid
    );
    let uuid = Uuid([7_u8; 16]);
    assert_eq!(
        Uuid::decode(Parameter::from(uuid).try_raw_value().unwrap()).unwrap(),
        uuid
    );
    let pg_date = PgDate::Finite(100);
    assert_eq!(
        PgDate::decode(
            Parameter::try_from(pg_date)
                .unwrap()
                .try_raw_value()
                .unwrap()
        )
        .unwrap(),
        pg_date
    );
    assert!(Parameter::try_from(None::<PgDate>).unwrap().is_null());
    assert_eq!(
        Parameter::try_from(None::<PgDate>).unwrap().oid(),
        Oid::DATE
    );

    let pg_time = PgTime(1_000_000);
    assert_eq!(
        PgTime::decode(
            Parameter::try_from(pg_time)
                .unwrap()
                .try_raw_value()
                .unwrap()
        )
        .unwrap(),
        pg_time
    );
    assert_eq!(
        PgTime(86_400_000_000).validate().unwrap(),
        PgTime(86_400_000_000)
    );
    assert!(matches!(PgTime(-1).validate(), Err(CodecError::Invalid(_))));
    assert!(matches!(
        PgTime(86_400_000_001).validate(),
        Err(CodecError::Invalid(_))
    ));
    assert!(Parameter::try_from(None::<PgTime>).unwrap().is_null());

    let pg_timetz = PgTimeTz {
        micros: 1_000_000,
        zone_offset_secs: 28_800,
    };
    assert_eq!(
        PgTimeTz::decode(
            Parameter::try_from(pg_timetz)
                .unwrap()
                .try_raw_value()
                .unwrap()
        )
        .unwrap(),
        pg_timetz
    );
    assert!(matches!(
        PgTimeTz {
            micros: 0,
            zone_offset_secs: 16 * 3600,
        }
        .validate(),
        Err(CodecError::Invalid(_))
    ));
    assert!(Parameter::try_from(None::<PgTimeTz>).unwrap().is_null());

    let pg_ts = PgTimestamp::Finite(123_456);
    assert_eq!(
        PgTimestamp::decode(Parameter::try_from(pg_ts).unwrap().try_raw_value().unwrap()).unwrap(),
        pg_ts
    );
    assert!(Parameter::try_from(None::<PgTimestamp>).unwrap().is_null());
    assert_eq!(
        Parameter::try_from(Some(pg_ts)).unwrap().oid(),
        Oid::TIMESTAMP
    );

    let pg_tstz = PgTimestampTz::finite(123_456);
    assert_eq!(
        PgTimestampTz::decode(
            Parameter::try_from(pg_tstz)
                .unwrap()
                .try_raw_value()
                .unwrap()
        )
        .unwrap(),
        pg_tstz
    );
    assert_eq!(PgTimestamp::from(pg_tstz), PgTimestamp::Finite(123_456));
    assert!(
        Parameter::try_from(None::<PgTimestampTz>)
            .unwrap()
            .is_null()
    );
    assert_eq!(
        Parameter::try_from(None::<PgTimestampTz>).unwrap().oid(),
        Oid::TIMESTAMPTZ
    );

    let interval = PgInterval::finite(500, 1, 2);
    assert_eq!(
        PgInterval::decode(
            Parameter::try_from(interval)
                .unwrap()
                .try_raw_value()
                .unwrap()
        )
        .unwrap(),
        interval
    );

    let jt = JsonText("{\"a\":1}");
    assert_eq!(
        JsonText::decode(jt.as_json_parameter().try_raw_value().unwrap()).unwrap(),
        jt
    );
    let mut jsonb_wire = Vec::new();
    compio_postgres::protocol::encode_bind(
        &mut jsonb_wire,
        "",
        "s1",
        &[jt.as_jsonb_parameter()],
        &compio_postgres::ResultFormats::All(Format::Binary),
        256,
    )
    .unwrap();
    // 确认内联 JsonbSlice 编码包含版本字节 0x01 + UTF-8 JSON 字节。
    assert!(jsonb_wire.windows(8).any(|w| w == b"\x01{\"a\":1}"));
    let mut jsonb_raw = vec![1_u8];
    jsonb_raw.extend_from_slice(b"{\"a\":1}");
    assert_eq!(
        JsonText::decode(RawValue {
            oid: Oid::JSONB,
            format: Format::Binary,
            bytes: Some(&jsonb_raw),
        })
        .unwrap(),
        jt
    );

    let jp = JsonPath("$.a");
    assert!(jp.as_parameter().try_raw_value().is_none());
    let mut jp_wire = Vec::new();
    compio_postgres::protocol::encode_bind(
        &mut jp_wire,
        "",
        "s1",
        &[jp.as_parameter()],
        &compio_postgres::ResultFormats::All(Format::Binary),
        256,
    )
    .unwrap();
    assert!(jp_wire.windows(4).any(|w| w == b"\x01$.a"));
    assert_eq!(
        JsonPath::decode(RawValue {
            oid: Oid::JSONPATH,
            format: Format::Text,
            bytes: Some(b"$.a"),
        })
        .unwrap(),
        jp
    );
    assert_eq!(
        JsonPath::decode(RawValue {
            oid: Oid::JSONPATH,
            format: Format::Binary,
            bytes: Some(b"\x01$.a"),
        })
        .unwrap(),
        jp
    );

    #[cfg(feature = "jiff")]
    {
        let t = jiff::civil::time(12, 34, 56, 789_012_000);
        let tp = Parameter::try_from(t).unwrap();
        assert_eq!(
            jiff::civil::Time::decode(tp.try_raw_value().unwrap()).unwrap(),
            t
        );
        assert!(
            Parameter::try_from(None::<jiff::civil::Time>)
                .unwrap()
                .is_null()
        );
        // 亚微秒精度与 24:00:00 边界必须被拒绝。
        let sub_us = jiff::civil::time(0, 0, 0, 500);
        assert!(matches!(
            Parameter::try_from(sub_us),
            Err(CodecError::Invalid(_))
        ));
        let p_24h = Parameter::try_from(PgTime(86_400_000_000)).unwrap();
        assert!(matches!(
            jiff::civil::Time::decode(p_24h.try_raw_value().unwrap()),
            Err(CodecError::Invalid(_))
        ));

        let pdt = jiff::civil::date(2026, 12, 1).to_datetime(t);
        let pdtp = Parameter::try_from(pdt).unwrap();
        assert_eq!(
            jiff::civil::DateTime::decode(pdtp.try_raw_value().unwrap()).unwrap(),
            pdt
        );
        // 覆盖 9999-12-31 哨兵日期与时间（超出 Timestamp::MAX 但属于合法 civil DateTime）及 2000 年前负微秒往返。
        for extreme_dt in [
            jiff::civil::date(9999, 12, 31).at(0, 0, 0, 0),
            jiff::civil::date(9999, 12, 31).at(23, 59, 59, 999_999_000),
            jiff::civil::date(1999, 12, 31).at(23, 59, 59, 999_999_000),
            jiff::civil::date(-4713, 11, 24).at(0, 0, 0, 0),
        ] {
            let ep = Parameter::try_from(extreme_dt).unwrap();
            assert_eq!(
                jiff::civil::DateTime::decode(ep.try_raw_value().unwrap()).unwrap(),
                extreme_dt
            );
        }
        // 早于 PostgreSQL 4713 BC 下限的 jiff civil DateTime 必须被拒绝。
        assert!(matches!(
            Parameter::try_from(jiff::civil::date(-9999, 1, 1).at(0, 0, 0, 0)),
            Err(CodecError::Invalid(_))
        ));
        // DateTime 亚微秒、±infinity、超出 jiff 年份边界及错配 OID 必须被拒绝。
        assert!(matches!(
            Parameter::try_from(jiff::civil::date(2026, 12, 1).at(0, 0, 0, 500)),
            Err(CodecError::Invalid(_))
        ));
        for inf_ts in [PgTimestamp::PositiveInfinity, PgTimestamp::NegativeInfinity] {
            let p_dt_inf = Parameter::try_from(inf_ts).unwrap();
            assert!(matches!(
                jiff::civil::DateTime::decode(p_dt_inf.try_raw_value().unwrap()),
                Err(CodecError::Invalid(_))
            ));
            let p_tz_inf = Parameter::try_from(PgTimestampTz::from(inf_ts)).unwrap();
            assert!(matches!(
                jiff::Timestamp::decode(p_tz_inf.try_raw_value().unwrap()),
                Err(CodecError::Invalid(_))
            ));
        }
        // 超出 jiff 9999 年上限的合法 PG 日期/时间戳必须返回转换错误。
        let far_pg_ts =
            Parameter::try_from(PgTimestamp::Finite(8_000_i64 * 366 * 86_400 * 1_000_000)).unwrap();
        assert!(jiff::civil::DateTime::decode(far_pg_ts.try_raw_value().unwrap()).is_err());
        // OID 严格隔离：TIMESTAMP 不可解码为 jiff::Timestamp，TIMESTAMPTZ 不可解码为 DateTime。
        assert!(matches!(
            jiff::Timestamp::decode(pdtp.try_raw_value().unwrap()),
            Err(CodecError::WrongType { .. })
        ));
        assert!(
            Parameter::try_from(None::<jiff::civil::DateTime>)
                .unwrap()
                .is_null()
        );

        let ts = jiff::tz::Offset::UTC.to_timestamp(pdt).unwrap();
        let tsp = Parameter::try_from(ts).unwrap();
        assert_eq!(
            jiff::Timestamp::decode(tsp.try_raw_value().unwrap()).unwrap(),
            ts
        );
        assert!(matches!(
            jiff::civil::DateTime::decode(tsp.try_raw_value().unwrap()),
            Err(CodecError::WrongType { .. })
        ));
        // 1970 年前带负亚秒的时间戳往返及亚微秒拒绝。
        let pre_epoch = jiff::Timestamp::new(-5, -123_456_000).unwrap();
        let pre_p = Parameter::try_from(pre_epoch).unwrap();
        assert_eq!(
            jiff::Timestamp::decode(pre_p.try_raw_value().unwrap()).unwrap(),
            pre_epoch
        );
        let neg_sub_us = jiff::Timestamp::new(-5, -123_456_500).unwrap();
        assert!(matches!(
            Parameter::try_from(neg_sub_us),
            Err(CodecError::Invalid(_))
        ));
        assert!(
            Parameter::try_from(None::<jiff::Timestamp>)
                .unwrap()
                .is_null()
        );
    }

    #[cfg(feature = "postgres-types")]
    {
        use ::postgres_types::{IsNull, ToSql, Type};
        use bytes::{BufMut, BytesMut};
        use compio_postgres::types::{decode_postgres, encode_postgres};

        #[derive(Debug, PartialEq, Eq)]
        struct TextOnlyTag(String);

        impl ToSql for TextOnlyTag {
            fn to_sql(
                &self,
                _ty: &Type,
                out: &mut BytesMut,
            ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
                out.put_slice(self.0.as_bytes());
                Ok(IsNull::No)
            }

            fn accepts(ty: &Type) -> bool {
                *ty == Type::TEXT
            }

            fn encode_format(&self, _ty: &Type) -> ::postgres_types::Format {
                ::postgres_types::Format::Text
            }

            ::postgres_types::to_sql_checked!();
        }

        let tag_in = TextOnlyTag("wire-3.2-text".to_owned());
        let encoded_tag = encode_postgres(&Type::TEXT, &tag_in, 128).unwrap();
        assert_eq!(encoded_tag.format(), Format::Text);
        // `postgres_types::FromSql` 契约仅覆盖二进制非空载荷；文本格式 SQL NULL 仍可解码为 `Option::None`。
        assert!(matches!(
            decode_postgres::<String>(&Type::TEXT, encoded_tag.raw_value()),
            Err(CodecError::WrongType {
                format: Format::Text,
                ..
            })
        ));
        assert_eq!(
            decode_postgres::<Option<String>>(
                &Type::TEXT,
                RawValue {
                    oid: Oid::TEXT,
                    format: Format::Text,
                    bytes: None,
                }
            )
            .unwrap(),
            None
        );

        assert_eq!(
            Oid::OID8_ARRAY.builtin_postgres_type().unwrap().oid(),
            Oid::OID8_ARRAY.0
        );
        assert_eq!(
            Oid::REGDATABASE_ARRAY
                .builtin_postgres_type()
                .unwrap()
                .oid(),
            Oid::REGDATABASE_ARRAY.0
        );
    }
}

#[cfg(feature = "serde_json")]
#[test]
fn zero_dom_json_and_jsonb_roundtrip() {
    use std::collections::BTreeMap;

    use compio_postgres::types::{Json, Jsonb, encode_json, encode_jsonb};

    let mut orig = BTreeMap::new();
    orig.insert("id".to_owned(), 42_i64);
    orig.insert("ver".to_owned(), 19_i64);

    let enc_json = encode_json(&orig, 512).unwrap();
    let Json(dec_json): Json<BTreeMap<String, i64>> = Json::decode(enc_json.raw_value()).unwrap();
    assert_eq!(dec_json, orig);

    let enc_jsonb = encode_jsonb(&orig, 512).unwrap();
    let Jsonb(dec_jsonb): Jsonb<BTreeMap<String, i64>> =
        Jsonb::decode(enc_jsonb.raw_value()).unwrap();
    assert_eq!(dec_jsonb, orig);

    // Json<T> 严格只接受 Oid::JSON，Jsonb<T> 严格只接受 Oid::JSONB。
    assert!(Json::<BTreeMap<String, i64>>::accepts(
        Oid::JSON,
        Format::Binary
    ));
    assert!(!Json::<BTreeMap<String, i64>>::accepts(
        Oid::JSONB,
        Format::Binary
    ));
    assert!(Jsonb::<BTreeMap<String, i64>>::accepts(
        Oid::JSONB,
        Format::Binary
    ));
    assert!(!Jsonb::<BTreeMap<String, i64>>::accepts(
        Oid::JSON,
        Format::Binary
    ));
    assert!(!Jsonb::<BTreeMap<String, i64>>::accepts(
        Oid::JSON,
        Format::Text
    ));
    assert!(matches!(
        Json::<BTreeMap<String, i64>>::decode(enc_jsonb.raw_value()),
        Err(CodecError::WrongType {
            oid: Oid::JSONB,
            ..
        })
    ));
    assert!(matches!(
        Jsonb::<BTreeMap<String, i64>>::decode(enc_json.raw_value()),
        Err(CodecError::WrongType { oid: Oid::JSON, .. })
    ));
}

#[cfg(feature = "serde_json")]
#[test]
fn serde_json_values_can_borrow_strings_from_the_row_payload() {
    use compio_postgres::types::{Json, Jsonb};
    use std::collections::BTreeMap;
    let document = r#"{"name":"borrowed"}"#;
    let value = RawValue {
        oid: Oid::JSON,
        format: Format::Text,
        bytes: Some(document.as_bytes()),
    };
    let Json(parsed) = value.decode::<Json<BTreeMap<&str, &str>>>().unwrap();
    let text = parsed["name"];
    assert_eq!(text, "borrowed");
    assert_eq!(
        text.as_ptr(),
        document.as_bytes()[document.find(text).unwrap()..].as_ptr()
    );
    let binary = [b"\x01".as_slice(), document.as_bytes()].concat();
    let Jsonb(parsed) = RawValue {
        oid: Oid::JSONB,
        format: Format::Binary,
        bytes: Some(&binary),
    }
    .decode::<Jsonb<BTreeMap<&str, &str>>>()
    .unwrap();
    let text = parsed["name"];
    assert_eq!(text, "borrowed");
    assert_eq!(
        text.as_ptr(),
        binary[1 + document.find(text).unwrap()..].as_ptr()
    );
}

#[cfg(feature = "postgres-types")]
#[test]
fn postgres_types_pg19_oid8_and_regdatabase_lookup() {
    use compio_postgres::types::{decode_postgres, encode_postgres};

    assert_eq!(
        Oid::OID8.builtin_postgres_type().unwrap().name(),
        "oid8",
        "PG 19 oid8 必须支持离线 Type 查找"
    );
    assert_eq!(
        Oid::REGDATABASE.builtin_postgres_type().unwrap().name(),
        "regdatabase",
        "PG 19 regdatabase 必须支持离线 Type 查找"
    );
    let ty = Oid::INT4.builtin_postgres_type().unwrap();
    let encoded = encode_postgres(&ty, &99_i32, 64).unwrap();
    let decoded: i32 = decode_postgres(&ty, encoded.raw_value()).unwrap();
    assert_eq!(decoded, 99);
}

#[cfg(feature = "postgres-types")]
#[test]
fn postgres_types_preserves_custom_text_encoding() {
    use compio_postgres::types::encode_postgres;
    use postgres_types::{IsNull, ToSql, Type};

    #[derive(Debug)]
    struct TextInt4;
    impl ToSql for TextInt4 {
        fn accepts(ty: &Type) -> bool {
            *ty == Type::INT4
        }
        fn to_sql(
            &self,
            _: &Type,
            out: &mut bytes::BytesMut,
        ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
            out.extend_from_slice(b"42");
            Ok(IsNull::No)
        }
        fn encode_format(&self, _: &Type) -> postgres_types::Format {
            postgres_types::Format::Text
        }
        postgres_types::to_sql_checked!();
    }

    let value = encode_postgres(&Type::INT4, &TextInt4, 2).unwrap();
    assert_eq!(value.raw_value().format, Format::Text);
    assert_eq!(value.raw_value().bytes, Some(b"42".as_slice()));
    assert!(encode_postgres(&Type::INT4, &TextInt4, 1).is_err());
}

#[cfg(feature = "uuid")]
#[test]
fn external_uuid_roundtrip() {
    let u = uuid::Uuid::from_bytes([0x11_u8; 16]);
    let p: Parameter<'_> = u.into();
    assert_eq!(p.oid(), Oid::UUID);
    let decoded = uuid::Uuid::decode(RawValue {
        oid: Oid::UUID,
        format: Format::Binary,
        bytes: Some(u.as_bytes()),
    })
    .unwrap();
    assert_eq!(decoded, u);
}

#[test]
fn array_dimensions_network_prefix_and_lexeme_views_are_checked() {
    use compio_postgres::types::{
        ArrayDimension, ArrayLayout, ArrayView, Network, TsVector, encode_array,
    };
    use std::net::{IpAddr, Ipv4Addr};

    let val = Parameter::from(42_i32);
    for (ndim, lower, valid) in [
        (6, i32::MAX - 1, true),
        (7, 1, false),
        (1, i32::MAX, false),
        (1, i32::MIN, true),
    ] {
        let dims = vec![
            ArrayDimension {
                len: 1,
                lower_bound: lower
            };
            ndim
        ];
        let enc = encode_array(ArrayLayout::INT4, &dims, &[val], 128);
        assert_eq!(enc.is_ok(), valid);
        let mut raw = i32::try_from(ndim).unwrap().to_be_bytes().to_vec();
        raw.extend_from_slice(&0_i32.to_be_bytes());
        raw.extend_from_slice(&Oid::INT4.0.to_be_bytes());
        for _ in &dims {
            raw.extend_from_slice(&1_i32.to_be_bytes());
            raw.extend_from_slice(&lower.to_be_bytes());
        }
        raw.extend_from_slice(&4_i32.to_be_bytes());
        raw.extend_from_slice(&42_i32.to_be_bytes());
        let view = ArrayView::parse(
            ArrayLayout::INT4,
            RawValue {
                oid: Oid::INT4_ARRAY,
                format: Format::Binary,
                bytes: Some(&raw),
            },
        );
        assert_eq!(view.is_ok(), valid);
    }

    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(Network::new(address, 33, false).is_err());
    assert!(Network::new(address, 24, true).is_err());
    let network = Network::new(address, 32, true).unwrap();
    assert_eq!(
        (network.address(), network.prefix_len(), network.is_cidr()),
        (address, 32, true)
    );

    let body = [0, 0, 0, 2, b'a', 0, 0, 0, b'b', 0, 0, 0];
    let raw = RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(&body),
    };
    let TsVector::Binary(bin) = TsVector::decode(raw).unwrap() else {
        panic!("预期二进制词位")
    };
    assert_eq!(bin.len(), 2);
    let mut iter = bin.lexemes();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.next().unwrap().word(), "a");
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.next().unwrap().word(), "b");
    assert_eq!(iter.len(), 0);
    let incomplete = RawValue {
        bytes: Some(&body[..8]),
        ..raw
    };
    assert!(TsVector::decode(incomplete).is_err());
}

#[test]
fn finite_temporal_ranges_match_postgresql() {
    use compio_postgres::types::{PgDate, PgTimestamp, PgTimestampTz};

    for (days, valid) in [
        (-2_451_546_i32, false),
        (-2_451_545, true),
        (2_145_031_948, true),
        (2_145_031_949, false),
    ] {
        assert_eq!(Parameter::try_from(PgDate::Finite(days)).is_ok(), valid);
        let bytes = days.to_be_bytes();
        let raw = RawValue {
            oid: Oid::DATE,
            format: Format::Binary,
            bytes: Some(&bytes),
        };
        assert_eq!(PgDate::decode(raw).is_ok(), valid);
    }
    for (us, valid) in [
        (-211_813_488_000_000_001_i64, false),
        (-211_813_488_000_000_000, true),
        (9_223_371_331_199_999_999, true),
        (9_223_371_331_200_000_000, false),
    ] {
        let value = PgTimestamp::Finite(us);
        assert_eq!(Parameter::try_from(value).is_ok(), valid);
        assert_eq!(
            Parameter::try_from(PgTimestampTz::Finite(us)).is_ok(),
            valid
        );
        let bytes = us.to_be_bytes();
        let raw = RawValue {
            oid: Oid::TIMESTAMP,
            format: Format::Binary,
            bytes: Some(&bytes),
        };
        assert_eq!(PgTimestamp::decode(raw).is_ok(), valid);
        assert_eq!(
            PgTimestampTz::decode(RawValue {
                oid: Oid::TIMESTAMPTZ,
                ..raw
            })
            .is_ok(),
            valid
        );
    }
}

#[cfg(feature = "jiff")]
#[test]
fn external_jiff_date_roundtrip() {
    for (date, expected_days) in [
        (jiff::civil::date(2000, 1, 1), 0_i32),
        (jiff::civil::date(2026, 11, 26), 9_826_i32),
        (jiff::civil::date(1969, 12, 31), -10_958_i32),
        (jiff::civil::date(9999, 12, 31), 2_921_939_i32),
        (jiff::civil::date(-4713, 11, 24), -2_451_545_i32),
    ] {
        let p = Parameter::try_from(date).unwrap();
        assert_eq!(p.oid(), Oid::DATE);
        let decoded = jiff::civil::Date::decode(RawValue {
            oid: Oid::DATE,
            format: Format::Binary,
            bytes: Some(&expected_days.to_be_bytes()),
        })
        .unwrap();
        assert_eq!(decoded, date);
        assert_eq!(
            jiff::civil::Date::decode(p.try_raw_value().unwrap()).unwrap(),
            date
        );
    }
    // 早于 PostgreSQL 下限的 jiff Date 必须被拒绝。
    assert!(matches!(
        Parameter::try_from(jiff::civil::date(-9999, 1, 1)),
        Err(CodecError::Invalid(_))
    ));
    // 无穷日期与超出 jiff -9999..=9999 年边界的 PG 日期必须拒绝。
    for inf_date in [PgDate::PositiveInfinity, PgDate::NegativeInfinity] {
        let p_inf = Parameter::try_from(inf_date).unwrap();
        assert!(matches!(
            jiff::civil::Date::decode(p_inf.try_raw_value().unwrap()),
            Err(CodecError::Invalid(_))
        ));
    }
    let far_pg_date = Parameter::try_from(PgDate::Finite(5_000_000)).unwrap();
    assert!(jiff::civil::Date::decode(far_pg_date.try_raw_value().unwrap()).is_err());
    assert!(
        Parameter::try_from(None::<jiff::civil::Date>)
            .unwrap()
            .is_null()
    );
}

#[test]
fn core_type_layouts_and_fast_codecs() {
    use std::str::FromStr;

    use compio_postgres::DatabaseError;
    use compio_postgres::types::{JsonPath, ScaledNumeric, TypedParameter};

    // 1. 错误值限制传递成本，参数布局须容纳内联标量；JsonPath 默认零拷贝二进制绑定；ScaledNumeric 支持 From 与 TypedParameter。
    assert!(size_of::<DatabaseError>() <= 8);
    assert!(size_of::<Error>() <= 24);
    assert!(size_of::<Parameter<'_>>() <= 24);
    assert_eq!(JsonPath::DEFAULT_FORMAT, Format::Binary);
    let scaled = encode_scaled_numeric(12345, 2, 64).unwrap();
    let p_scaled = Parameter::from(&scaled);
    assert_eq!(p_scaled.oid(), Oid::NUMERIC);
    assert_eq!(p_scaled.format(), Format::Binary);
    let p_scaled_some = Parameter::from(Some(&scaled));
    assert_eq!(p_scaled_some.oid(), Oid::NUMERIC);
    let p_scaled_none = Parameter::from(None::<&ScaledNumeric>);
    assert_eq!(p_scaled_none.oid(), Oid::NUMERIC);
    assert!(p_scaled_none.is_null());

    // 2. Uuid Display（36 字节栈缓冲）与 FromStr（规范 36 B / 紧凑 32 B / 大括号 / 非法拒绝）。
    let uuid = Uuid([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ]);
    let text = uuid.to_string();
    assert_eq!(text, "01234567-89ab-cdef-fedc-ba9876543210");
    assert_eq!(Uuid::from_str(&text).unwrap(), uuid);
    assert_eq!(Uuid::from_str(&text.to_uppercase()).unwrap(), uuid);
    assert_eq!(
        Uuid::from_str("0123456789abcdeffedcba9876543210").unwrap(),
        uuid
    );
    assert_eq!(
        Uuid::from_str("{01234567-89ab-cdef-fedc-ba9876543210}").unwrap(),
        uuid
    );
    assert!(Uuid::from_str("01234567_89ab-cdef-fedc-ba9876543210").is_err());
    assert!(Uuid::from_str("01234567-89ab-cdef-fedc-ba987654321g").is_err());
    assert!(matches!(
        Uuid::decode(RawValue {
            oid: Oid::UUID,
            format: Format::Text,
            bytes: Some(&[0xFF; 36]),
        }),
        Err(CodecError::InvalidUtf8)
    ));

    // 3. bytea 文本解码（单遍 \x 十六进制 + 空 \x + escape 转义 + 错误拦截）。
    let hex_dec = Vec::<u8>::decode(RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(b"\\xdeadBEEF00ff"),
    })
    .unwrap();
    assert_eq!(hex_dec, [0xde, 0xad, 0xbe, 0xef, 0x00, 0xff]);
    let hex_empty = Vec::<u8>::decode(RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(b"\\x"),
    })
    .unwrap();
    assert!(hex_empty.is_empty());
    assert!(
        Vec::<u8>::decode(RawValue {
            oid: Oid::BYTEA,
            format: Format::Text,
            bytes: Some(b"\\xabc"),
        })
        .is_err()
    );
    let esc_dec = Vec::<u8>::decode(RawValue {
        oid: Oid::BYTEA,
        format: Format::Text,
        bytes: Some(b"A\\\\\\001Z"),
    })
    .unwrap();
    assert_eq!(esc_dec, b"A\\\x01Z");

    // 4. ASCII 文本整数快路径与非 UTF-8 错误区分。
    assert_eq!(
        i16::decode(RawValue {
            oid: Oid::INT2,
            format: Format::Text,
            bytes: Some(b"-32768"),
        })
        .unwrap(),
        i16::MIN
    );
    assert_eq!(
        i32::decode(RawValue {
            oid: Oid::INT4,
            format: Format::Text,
            bytes: Some(b"+2147483647"),
        })
        .unwrap(),
        i32::MAX
    );
    assert_eq!(
        i64::decode(RawValue {
            oid: Oid::INT8,
            format: Format::Text,
            bytes: Some(b"-9223372036854775808"),
        })
        .unwrap(),
        i64::MIN
    );
    assert_eq!(
        Oid::decode(RawValue {
            oid: Oid::OID,
            format: Format::Text,
            bytes: Some(b"4294967295"),
        })
        .unwrap(),
        Oid(u32::MAX)
    );
    assert!(
        i64::decode(RawValue {
            oid: Oid::INT8,
            format: Format::Text,
            bytes: Some(b"9223372036854775808"),
        })
        .is_err()
    );
    assert!(matches!(
        i32::decode(RawValue {
            oid: Oid::INT4,
            format: Format::Text,
            bytes: Some(b"\xff12"),
        }),
        Err(CodecError::InvalidUtf8)
    ));

    // 5. DataRowIter::nth O(k) 跳过与耗尽边界。
    let mut dr_payload = Vec::new();
    dr_payload.extend_from_slice(&5_u16.to_be_bytes());
    for i in 0_i32..5 {
        if i == 2 {
            dr_payload.extend_from_slice(&(-1_i32).to_be_bytes());
        } else {
            dr_payload.extend_from_slice(&4_i32.to_be_bytes());
            dr_payload.extend_from_slice(&(i * 10).to_be_bytes());
        }
    }
    let msg = parse_backend(Frame {
        tag: b'D',
        payload: &dr_payload,
    })
    .unwrap();
    let BackendMessage::DataRow(row) = msg else {
        panic!("预期解析得到 DataRow 消息");
    };
    let mut it = row.iter();
    assert_eq!(it.nth(2), Some(None));
    assert_eq!(it.nth(1), Some(Some(&40_i32.to_be_bytes()[..])));
    assert_eq!(it.nth(1), None);
    assert_eq!(it.len(), 0);

    // 6. NumericView::fmt（栈缓冲内 + 超 128 B 溢出直写 + 特殊值）与 encode_scaled_numeric（u64 & u128 路径）。
    let cases: &[(i128, u16, &str)] = &[
        (0, 0, "0"),
        (0, 3, "0.000"),
        (42, 5, "0.00042"),
        (-12_345_678, 2, "-123456.78"),
        (i128::from(i64::MIN), 4, "-922337203685477.5808"),
        (
            170_141_183_460_469_231_731_687_303_715_884_105_727,
            6,
            "170141183460469231731687303715884.105727",
        ),
        (i128::MIN, 0, "-170141183460469231731687303715884105728"),
    ];
    for &(mantissa, scale, expected) in cases {
        let enc = encode_scaled_numeric(mantissa, scale, 128).unwrap();
        let view = NumericView::decode(enc.raw_value()).unwrap();
        assert_eq!(view.to_string(), expected);
    }
    let huge_str = format!("{}.{}", "9".repeat(140), "1".repeat(40));
    let huge_enc = encode_numeric_str(&huge_str, 512).unwrap();
    let huge_view = NumericView::decode(huge_enc.raw_value()).unwrap();
    assert_eq!(huge_view.to_string(), huge_str);

    // 7. IPv6 Network 内联参数与 IpAddr 直接解码。
    let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    assert!(Network::new(IpAddr::V6(v6), 64, true).is_err());
    let net6 = Network::new(IpAddr::V6(v6), 128, true).unwrap();
    let p_net6 = Parameter::from(net6);
    assert_eq!(p_net6.oid(), Oid::CIDR);
    let mut raw_v6 = [0_u8; 20];
    raw_v6[0] = 3;
    raw_v6[1] = 128;
    raw_v6[2] = 0;
    raw_v6[3] = 16;
    raw_v6[4..20].copy_from_slice(&v6.octets());
    assert_eq!(
        IpAddr::decode(RawValue {
            oid: Oid::INET,
            format: Format::Binary,
            bytes: Some(&raw_v6),
        })
        .unwrap(),
        IpAddr::V6(v6)
    );
}

#[cfg(feature = "serde_json")]
#[test]
fn encode_json_and_jsonb_exact_small_max_bytes_boundary() {
    use compio_postgres::types::{encode_json, encode_jsonb};

    // 预算按最终载荷字节数计算，JSONB 的版本字节也计入上限。
    let j0 = encode_json(&0_i32, 1).unwrap();
    assert_eq!(j0.as_bytes(), Some(&b"0"[..]));

    let jb0 = encode_jsonb(&0_i32, 2).unwrap();
    assert_eq!(jb0.as_bytes(), Some(&b"\x010"[..]));
    assert!(matches!(encode_jsonb(&0_i32, 1), Err(CodecError::Limit(_))));

    let jb123 = encode_jsonb(&123_i32, 4).unwrap();
    assert_eq!(jb123.as_bytes(), Some(&b"\x01123"[..]));
    assert!(matches!(
        encode_jsonb(&123_i32, 3),
        Err(CodecError::Limit(_))
    ));
}

#[test]
fn row_layout_and_temporal_codec_contracts() {
    use std::str::FromStr;

    use compio_postgres::{OwnedRows, Portal, PreparedStatement, RowView, TcpTransport};

    // 1. 行视图借用列布局和一个切片，行迭代器还借用行尾偏移切片及前序游标（48 B 仍在单缓存行内）。
    assert_eq!(size_of::<RowView<'_>>(), 3 * size_of::<usize>());
    assert_eq!(size_of::<OwnedRows<'_>>(), 6 * size_of::<usize>());
    // 数组视图含两个切片及元素数，OID 与空值标志按机器字对齐。
    let array_flags = (size_of::<u32>() + size_of::<bool>()).next_multiple_of(align_of::<usize>());
    assert_eq!(
        size_of::<ArrayView<'_>>(),
        5 * size_of::<usize>() + array_flags
    );
    // 预备语句内联承载 96 字节双层预烘焙 Bind+Execute+Sync 模板，整体严格控制在 3 缓存行（192 B）以内。
    assert!(size_of::<PreparedStatement>() <= 192);
    assert!(size_of::<Portal<'_, TcpTransport>>() <= 96);

    // 2. 超长十进制字符串在分配任何堆缓冲前即被 max_bytes 拒绝。
    let huge = "1".repeat(200_000);
    assert!(matches!(
        encode_numeric_str(&huge, 64),
        Err(CodecError::Limit(_))
    ));

    // 3. PgLsn::from_str 严格拒绝带前导 '+' 或 '-' 号的十六进制段。
    assert_eq!(
        PgLsn::from_str("1A/2B").unwrap(),
        PgLsn((0x1A << 32) | 0x2B)
    );
    for bad in ["+1/2", "1/+2", "-1/2", "1/-2", "/2", "1/", "1/2/3"] {
        assert!(
            PgLsn::from_str(bad).is_err(),
            "PgLsn 应拒绝非法输入 {bad:?}"
        );
    }
}

#[test]
fn wire_codecs_and_iterator_boundaries() {
    // 1. 帧长高位越界（>= 0x8000_0000）必须返回 InvalidFrameLength 而非透传大长度。
    for bad_len in [0x8000_0000_u32, 0xFFFF_FFFF_u32] {
        let mut raw = [0_u8; 5];
        raw[0] = b'D';
        raw[1..5].copy_from_slice(&bad_len.to_be_bytes());
        assert!(matches!(
            parse_frame(&raw, usize::MAX),
            Err(ProtocolError::InvalidFrameLength(_))
        ));
    }

    // 2. StringList 语义相等：Authentication::Sasl（末尾带双 NUL）与 NegotiateProtocolVersion 列表一致时应相等。
    let sasl_payload = b"\0\0\0\x0aSCRAM-SHA-256\0OAUTHBEARER\0\0";
    let BackendMessage::Authentication(Authentication::Sasl(sasl_list)) = parse_backend(Frame {
        tag: b'R',
        payload: sasl_payload,
    })
    .unwrap() else {
        panic!("预期 Authentication::Sasl");
    };
    let mut npv_payload = Vec::new();
    npv_payload.extend_from_slice(&0x0003_0002_u32.to_be_bytes());
    npv_payload.extend_from_slice(&2_u32.to_be_bytes());
    npv_payload.extend_from_slice(b"SCRAM-SHA-256\0OAUTHBEARER\0");
    let BackendMessage::NegotiateProtocolVersion(neg) = parse_backend(Frame {
        tag: b'v',
        payload: &npv_payload,
    })
    .unwrap() else {
        panic!("预期 NegotiateProtocolVersion");
    };
    assert_eq!(sasl_list, neg.unrecognized_options);

    // 3. encode_startup 过量附加参数须前置 O(1) 拒绝，不遍历或写入半包。
    let many_extra = vec![("k", "v"); 4000];
    let mut startup_buf = Vec::new();
    assert!(matches!(
        encode_startup(&mut startup_buf, "u", "d", &many_extra),
        Err(Error::Limit(_))
    ));
    assert!(startup_buf.is_empty());

    // 4. ArrayValues::nth O(k) 跳过与耗尽边界。
    let arr_enc = encode_array(
        ArrayLayout::INT4,
        &[ArrayDimension {
            len: 5,
            lower_bound: 1,
        }],
        &[
            Parameter::from(10_i32),
            Parameter::null(Oid::INT4),
            Parameter::from(30_i32),
            Parameter::from(40_i32),
            Parameter::from(50_i32),
        ],
        256,
    )
    .unwrap();
    let arr_view = ArrayView::parse(ArrayLayout::INT4, arr_enc.raw_value()).unwrap();
    let mut arr_it = arr_view.values();
    assert_eq!(arr_it.nth(1).unwrap().bytes, None);
    assert_eq!(
        arr_it.nth(1).unwrap().bytes,
        Some(&40_i32.to_be_bytes()[..])
    );
    assert_eq!(arr_it.nth(5), None);
    assert_eq!(arr_it.len(), 0);

    // 5. encode_numeric_str 大小写无关特殊值（PG 19 规则）与超 128 B 栈暂存溢出回退。
    for (input, expected_sign) in [
        ("nan", NumericSign::NaN),
        ("NaN", NumericSign::NaN),
        ("infinity", NumericSign::PositiveInfinity),
        ("+INFINITY", NumericSign::PositiveInfinity),
        ("inf", NumericSign::PositiveInfinity),
        ("+Inf", NumericSign::PositiveInfinity),
        ("-infinity", NumericSign::NegativeInfinity),
        ("-INF", NumericSign::NegativeInfinity),
    ] {
        let enc = encode_numeric_str(input, 64).unwrap();
        let view = NumericView::decode(enc.raw_value()).unwrap();
        assert_eq!(view.sign(), expected_sign, "输入 {input:?} 符号不匹配");
    }
    let long_num = "1234".repeat(80);
    let long_enc = encode_numeric_str(&long_num, 512).unwrap();
    let long_view = NumericView::decode(long_enc.raw_value()).unwrap();
    assert_eq!(long_view.to_string(), long_num);

    // 6. PgLsn::Display 按 PG 19 {:X}/{:08X} 格式化，非法 UTF-8 统一报 InvalidUtf8。
    assert_eq!(PgLsn((0x16 << 32) | 0x0000_002A).to_string(), "16/0000002A");
    assert_eq!(PgLsn((0x1A << 32) | 0xB374_D848).to_string(), "1A/B374D848");
    assert!(matches!(
        PgLsn::decode(RawValue {
            oid: Oid::PG_LSN,
            format: Format::Text,
            bytes: Some(b"\xff/0"),
        }),
        Err(CodecError::InvalidUtf8)
    ));
    assert!(matches!(
        bool::decode(RawValue {
            oid: Oid::BOOL,
            format: Format::Text,
            bytes: Some(b"\xff"),
        }),
        Err(CodecError::InvalidUtf8)
    ));

    // 7. encode_bits 对超出 i32::MAX 的位长在分配前即刻拒绝。
    assert!(matches!(
        encode_bits(Oid::VARBIT, 0x8000_0000_u32, &[], 16),
        Err(CodecError::Invalid(_))
    ));

    // 8. Option<T>::decode 类型不匹配时返回 CodecError::WrongType。
    assert!(matches!(
        Option::<i32>::decode(RawValue {
            oid: Oid::TEXT,
            format: Format::Binary,
            bytes: None,
        }),
        Err(CodecError::WrongType { oid: Oid::TEXT, .. })
    ));

    // 9. JsonPath 参数绑定与 BitString::to_encoded 编解码往返。
    use compio_postgres::types::{BitString, JsonPath, Parameter, TypedParameter};
    let jp_param = Parameter::jsonpath("$.items[*].id");
    assert_eq!(jp_param.oid(), Oid::JSONPATH);
    assert_eq!(jp_param.format(), Format::Binary);
    let jp = JsonPath("$.items[*].id");
    assert_eq!(jp.as_parameter().oid(), Oid::JSONPATH);
    assert_eq!(jp.into_parameter().oid(), Oid::JSONPATH);
    let decoded_jp = JsonPath::decode(RawValue {
        oid: Oid::JSONPATH,
        format: Format::Binary,
        bytes: Some(b"\x01$.items[*].id"),
    })
    .unwrap();
    assert_eq!(decoded_jp.0, "$.items[*].id");

    let bits = BitString::new(10, &[0b1011_0101, 0b1100_0000]).unwrap();
    let encoded_bits = bits.to_encoded(Oid::VARBIT, 32).unwrap();
    assert_eq!(encoded_bits.parameter().oid(), Oid::VARBIT);
    let decoded_bits = BitString::decode(RawValue {
        oid: Oid::VARBIT,
        format: Format::Binary,
        bytes: encoded_bits.as_bytes(),
    })
    .unwrap();
    assert_eq!(decoded_bits.bit_len(), 10);
    assert_eq!(decoded_bits.as_bytes(), &[0b1011_0101, 0b1100_0000]);

    // 10. 公开 protocol 子模块完整扩展查询编码器对称性及 NUL 前检。
    use compio_postgres::protocol::{
        encode_bind, encode_close_portal, encode_close_statement, encode_describe_statement,
        encode_execute, encode_parse,
    };
    let mut wire = Vec::new();
    encode_parse(&mut wire, "s1", "SELECT $1::int4", &[Oid::INT4], 256).unwrap();
    assert_eq!(wire[0], b'P');
    wire.clear();
    encode_describe_statement(&mut wire, "s1", 256).unwrap();
    assert_eq!(wire[0], b'D');
    assert_eq!(wire[5], b'S');
    wire.clear();
    encode_bind(
        &mut wire,
        "p1",
        "s1",
        &[Parameter::from(7_i32)],
        &compio_postgres::ResultFormats::All(Format::Binary),
        256,
    )
    .unwrap();
    assert_eq!(wire[0], b'B');
    wire.clear();
    encode_execute(&mut wire, "p1", 10, 256).unwrap();
    assert_eq!(wire[0], b'E');
    wire.clear();
    encode_close_statement(&mut wire, "s1", 256).unwrap();
    assert_eq!(wire[0], b'C');
    assert_eq!(wire[5], b'S');
    wire.clear();
    encode_close_portal(&mut wire, "p1", 256).unwrap();
    assert_eq!(wire[0], b'C');
    assert_eq!(wire[5], b'P');
    assert!(matches!(
        encode_parse(&mut wire, "s\0", "SELECT 1", &[], 256),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        encode_describe_statement(&mut wire, "s\0", 256),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        encode_bind(
            &mut wire,
            "p\0",
            "s1",
            &[],
            &compio_postgres::ResultFormats::All(Format::Binary),
            256,
        ),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        encode_execute(&mut wire, "p\0", 0, 256),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        encode_close_statement(&mut wire, "s\0", 256),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        encode_close_portal(&mut wire, "p\0", 256),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn vec_u8_parameter_and_fused_iterators_contracts() {
    use compio_postgres::{
        protocol::{encode_bind, parse_backend},
        types::TypedParameter,
    };
    use std::iter::FusedIterator;

    fn assert_fused<I: ExactSizeIterator + FusedIterator + Clone>(iter: I) {
        let expected_len = iter.len();
        let mut cloned = iter.clone();
        assert_eq!(iter.len(), expected_len);
        let mut count = 0usize;
        while cloned.next().is_some() {
            count += 1;
            assert_eq!(cloned.len(), expected_len - count);
        }
        assert_eq!(count, expected_len);
        assert!(cloned.next().is_none());
        assert!(cloned.next().is_none());
    }

    fn assert_double_ended_fused<
        I: ExactSizeIterator + DoubleEndedIterator + FusedIterator + Clone,
    >(
        iter: I,
    ) {
        assert_fused(iter.clone());
        let mut rev = iter.rev();
        while rev.next().is_some() {}
        assert!(rev.next().is_none());
    }

    // 1. &Vec<u8> 与 &String 对称实现 Parameter 与 TypedParameter（含 Option<&Vec<u8>>）。
    let bytes = vec![0xDE_u8, 0xAD, 0xBE, 0xEF];
    assert_eq!(<&Vec<u8> as TypedParameter>::DEFAULT_OID, Oid::BYTEA);
    let mut wire_vec = Vec::new();
    let mut wire_slice = Vec::new();
    encode_bind(
        &mut wire_vec,
        "",
        "s1",
        &[
            Parameter::from(&bytes),
            Parameter::from(Option::<&Vec<u8>>::None),
        ],
        &compio_postgres::ResultFormats::BINARY,
        256,
    )
    .unwrap();
    encode_bind(
        &mut wire_slice,
        "",
        "s1",
        &[
            Parameter::from(bytes.as_slice()),
            Parameter::from(Option::<&[u8]>::None),
        ],
        &compio_postgres::ResultFormats::BINARY,
        256,
    )
    .unwrap();
    assert_eq!(wire_vec, wire_slice);

    // 2. 所有公开 ExactSizeIterator 均实现 FusedIterator。
    let err_payload = b"SERROR\0C22012\0Mdiv0\0\0";
    let BackendMessage::ErrorResponse(err) = parse_backend(Frame {
        tag: b'E',
        payload: err_payload,
    })
    .unwrap() else {
        panic!("预期 ErrorResponse");
    };
    assert_fused(err.fields());

    let mut data_row_payload = Vec::new();
    data_row_payload.extend_from_slice(&1_u16.to_be_bytes());
    data_row_payload.extend_from_slice(&4_i32.to_be_bytes());
    data_row_payload.extend_from_slice(&7_i32.to_be_bytes());
    let BackendMessage::DataRow(dr) = parse_backend(Frame {
        tag: b'D',
        payload: &data_row_payload,
    })
    .unwrap() else {
        panic!("预期 DataRow");
    };
    assert_fused(dr.iter());

    let arr_enc = encode_array(
        ArrayLayout::INT4,
        &[ArrayDimension {
            len: 2,
            lower_bound: 1,
        }],
        &[Parameter::from(1_i32), Parameter::null(Oid::INT4)],
        128,
    )
    .unwrap();
    let arr = ArrayView::parse(
        ArrayLayout::INT4,
        RawValue {
            oid: Oid::INT4_ARRAY,
            format: Format::Binary,
            bytes: arr_enc.as_bytes(),
        },
    )
    .unwrap();
    assert_fused(arr.values());
    assert_double_ended_fused(arr.dimensions());

    let mut param_desc_payload = Vec::new();
    param_desc_payload.extend_from_slice(&2_u16.to_be_bytes());
    param_desc_payload.extend_from_slice(&Oid::INT4.0.to_be_bytes());
    param_desc_payload.extend_from_slice(&Oid::TEXT.0.to_be_bytes());
    let BackendMessage::ParameterDescription(param_desc) = parse_backend(Frame {
        tag: b't',
        payload: &param_desc_payload,
    })
    .unwrap() else {
        panic!("预期 ParameterDescription");
    };
    assert_double_ended_fused(param_desc.iter());

    let mut copy_in_payload = vec![1_u8];
    copy_in_payload.extend_from_slice(&2_u16.to_be_bytes());
    copy_in_payload.extend_from_slice(&0_u16.to_be_bytes());
    copy_in_payload.extend_from_slice(&1_u16.to_be_bytes());
    let BackendMessage::CopyInResponse(copy_resp) = parse_backend(Frame {
        tag: b'G',
        payload: &copy_in_payload,
    })
    .unwrap() else {
        panic!("预期 CopyInResponse");
    };
    assert_double_ended_fused(copy_resp.column_formats());
    copy_in_payload[0] = 0;
    for tag in *b"GH" {
        assert!(matches!(
            parse_backend(Frame {
                tag,
                payload: &copy_in_payload
            }),
            Err(ProtocolError::InvalidField(_))
        ));
    }

    let tsv = TsVector::decode(RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(b"\0\0\0\x01cat\0\0\x01\0\x01"),
    })
    .unwrap();
    let mut lexemes = tsv.binary_lexemes().unwrap();
    let lexeme = lexemes.next().unwrap();
    assert_double_ended_fused(lexeme.positions());
    assert_fused(tsv.binary_lexemes().unwrap());

    let num_a = encode_scaled_numeric(12345, 2, 128).unwrap();
    let num_b = encode_scaled_numeric(12345, 2, 128).unwrap();
    let num_c = encode_scaled_numeric(12346, 2, 128).unwrap();
    assert_eq!(num_a, num_b);
    assert_ne!(num_a, num_c);
    let num_view = NumericView::decode(RawValue {
        oid: Oid::NUMERIC,
        format: Format::Binary,
        bytes: Some(num_a.as_bytes()),
    })
    .unwrap();
    assert_fused(num_view.digits());

    assert_eq!(
        PgTimestampTz::Finite(0).validate().unwrap(),
        PgTimestampTz::Finite(0)
    );
    assert_eq!(
        PgTimestampTz::PositiveInfinity.validate().unwrap(),
        PgTimestampTz::PositiveInfinity
    );
    assert_eq!(
        PgTimestampTz::NegativeInfinity.validate().unwrap(),
        PgTimestampTz::NegativeInfinity
    );
    assert!(matches!(
        PgTimestampTz::Finite(i64::MIN).validate(),
        Err(CodecError::Invalid(_))
    ));

    // 验证 Rust 1.100 稳定版 `!`（及 `std::convert::Infallible` 别名）可直接转换为 `Error` 与 `CodecError`。
    fn infallible_to_error(res: Result<i32, !>) -> Result<i32, Error> {
        Ok(res?)
    }
    fn infallible_to_codec_error(
        res: Result<i32, std::convert::Infallible>,
    ) -> Result<i32, CodecError> {
        Ok(res?)
    }
    assert_eq!(infallible_to_error(Ok(7)).unwrap(), 7);
    assert_eq!(infallible_to_codec_error(Ok(9)).unwrap(), 9);
}

#[test]
fn pg19_interval_infinity_bitstring_ord_binary_tsvector_and_negative_count_contracts() {
    // 1. PostgreSQL 17+/19 PgInterval 正负无穷、相等性与边界哨兵拒绝，以及 PgDate 无穷全序。
    let neg_inf = PgInterval::NegativeInfinity.validate().unwrap();
    let zero_iv = PgInterval::finite(0, 0, 0).validate().unwrap();
    let pos_iv = PgInterval::finite(1_000_000, 1, 0).validate().unwrap();
    let pos_inf = PgInterval::PositiveInfinity.validate().unwrap();
    assert_ne!(neg_inf, zero_iv);
    assert_ne!(zero_iv, pos_iv);
    assert_ne!(pos_iv, pos_inf);
    assert!(PgDate::NegativeInfinity < PgDate::Finite(0));
    assert!(PgDate::Finite(0) < PgDate::PositiveInfinity);

    assert!(matches!(
        PgInterval::finite(i64::MIN, 0, 0).validate(),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        PgInterval::finite(0, i32::MIN, 0).validate(),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        PgInterval::finite(i64::MAX, i32::MAX, i32::MAX).validate(),
        Err(CodecError::Invalid(_))
    ));

    let p_pos_inf = Parameter::try_from(PgInterval::PositiveInfinity).unwrap();
    let mut pos_inf_bytes = Vec::with_capacity(16);
    pos_inf_bytes.extend_from_slice(&i64::MAX.to_be_bytes());
    pos_inf_bytes.extend_from_slice(&i32::MAX.to_be_bytes());
    pos_inf_bytes.extend_from_slice(&i32::MAX.to_be_bytes());
    assert_eq!(
        p_pos_inf.try_raw_value().unwrap(),
        RawValue {
            oid: Oid::INTERVAL,
            format: Format::Binary,
            bytes: Some(&pos_inf_bytes),
        }
    );
    assert_eq!(
        PgInterval::decode(p_pos_inf.try_raw_value().unwrap()).unwrap(),
        PgInterval::PositiveInfinity
    );

    let p_neg_inf = Parameter::try_from(PgInterval::NegativeInfinity).unwrap();
    let mut neg_inf_bytes = Vec::with_capacity(16);
    neg_inf_bytes.extend_from_slice(&i64::MIN.to_be_bytes());
    neg_inf_bytes.extend_from_slice(&i32::MIN.to_be_bytes());
    neg_inf_bytes.extend_from_slice(&i32::MIN.to_be_bytes());
    assert_eq!(
        PgInterval::decode(p_neg_inf.try_raw_value().unwrap()).unwrap(),
        PgInterval::NegativeInfinity
    );
    assert_eq!(
        PgInterval::decode(RawValue {
            oid: Oid::INTERVAL,
            format: Format::Binary,
            bytes: Some(&neg_inf_bytes),
        })
        .unwrap(),
        PgInterval::NegativeInfinity
    );
    // 半途 i64::MIN（非完整 -infinity 三元哨兵）在线协议解码时同样必须拒绝。
    let mut partial_min = [0_u8; 16];
    partial_min[0] = 0x80;
    assert!(matches!(
        PgInterval::decode(RawValue {
            oid: Oid::INTERVAL,
            format: Format::Binary,
            bytes: Some(&partial_min),
        }),
        Err(CodecError::Invalid(_))
    ));
    assert_eq!(
        Parameter::try_from(None::<PgInterval>)
            .unwrap()
            .try_raw_value()
            .unwrap()
            .bytes,
        None
    );

    // 2. BitString 按 PostgreSQL bitcmp 最高有效位字典序比较（B'1' > B'01'，B'1' < B'10'）。
    let b_one = BitString::new(1, b"\x80").unwrap();
    let b_zero_one = BitString::new(2, b"\x40").unwrap();
    let b_one_zero = BitString::new(2, b"\x80").unwrap();
    assert!(b_one > b_zero_one);
    assert!(b_one < b_one_zero);

    // 3. BinaryTsVector 的 Copy / len / is_empty / IntoIterator 与 ScaledNumeric Display + view()。
    let TsVector::Binary(bin_tsv) = TsVector::decode(RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(b"\0\0\0\x01cat\0\0\x01\0\x01"),
    })
    .unwrap() else {
        panic!("预期 Binary TsVector");
    };
    let copied_tsv = bin_tsv;
    assert_eq!(copied_tsv.len(), 1);
    assert!(!copied_tsv.is_empty());
    let collected_lexemes: Vec<&str> = copied_tsv.into_iter().map(|l| l.word()).collect();
    assert_eq!(collected_lexemes, vec!["cat"]);

    let scaled = encode_scaled_numeric(-12345, 2, 128).unwrap();
    assert_eq!(scaled.to_string(), "-123.45");
    assert_eq!(scaled.view().sign(), NumericSign::Negative);

    // Numeric NaN / ±Infinity 严禁携带非零 weight 或非零 scale（与 PostgreSQL numeric_recv 对齐）。
    for (sign_bits, weight, dscale) in [
        (0xC000_u16, 1_i16, 0_u16),
        (0xC000, 0, 2),
        (0xD000, -1, 0),
        (0xF000, 0, 1),
    ] {
        let mut bad_num = Vec::with_capacity(8);
        bad_num.extend_from_slice(&0_u16.to_be_bytes());
        bad_num.extend_from_slice(&weight.to_be_bytes());
        bad_num.extend_from_slice(&sign_bits.to_be_bytes());
        bad_num.extend_from_slice(&dscale.to_be_bytes());
        assert!(matches!(
            NumericView::decode(RawValue {
                oid: Oid::NUMERIC,
                format: Format::Binary,
                bytes: Some(&bad_num),
            }),
            Err(CodecError::Invalid(_))
        ));
    }
    assert!(matches!(
        compio_postgres::types::encode_numeric(NumericSign::NaN, 1, 0, &[], 64),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        compio_postgres::types::encode_numeric(NumericSign::PositiveInfinity, 0, 1, &[], 64),
        Err(CodecError::Invalid(_))
    ));

    // EncodedValue::try_clone / try_into_bytes、u32 XID/CID、OwnedRows 双向迭代与 decode_postgres 空值契约。
    let enc_orig = encode_numeric_str("98.76", 64).unwrap();
    let enc_copy = enc_orig.try_clone().unwrap();
    assert_eq!(enc_orig, enc_copy);
    assert!(enc_copy.try_into_bytes().unwrap().is_some());
    for sys_oid in [Oid::OID, Oid::XID, Oid::CID] {
        let raw_u32 = RawValue {
            oid: sys_oid,
            format: Format::Binary,
            bytes: Some(&42_u32.to_be_bytes()),
        };
        assert_eq!(u32::decode(raw_u32).unwrap(), 42);
    }
    let empty_batch = compio_postgres::OwnedBatch::new(64, compio_postgres::AllocationPolicy::Grow);
    let mut empty_rows = empty_batch.rows();
    assert_eq!(empty_rows.len(), 0);
    assert!(empty_rows.next().is_none());
    assert!(empty_rows.next_back().is_none());
    assert!(empty_rows.nth_back(0).is_none());
    assert_eq!(empty_batch.rows().rfold(0_usize, |acc, _| acc + 1), 0);
    #[cfg(feature = "postgres-types")]
    {
        assert!(matches!(
            compio_postgres::types::decode_postgres::<i32>(
                &::postgres_types::Type::INT4,
                RawValue {
                    oid: Oid::INT4,
                    format: Format::Binary,
                    bytes: None,
                },
            ),
            Err(CodecError::UnexpectedNull)
        ));
        assert_eq!(
            compio_postgres::types::decode_postgres::<Option<i32>>(
                &::postgres_types::Type::INT4,
                RawValue {
                    oid: Oid::INT4,
                    format: Format::Text,
                    bytes: None,
                },
            )
            .unwrap(),
            None
        );
    }

    // 4. TsVector / TsQuery / MultiRangeView 拒绝负 i32 头部计数，bytea 文本模式拒绝非法 UTF-8。
    let neg_count = (-1_i32).to_be_bytes();
    assert!(matches!(
        TsVector::decode(RawValue {
            oid: Oid::TSVECTOR,
            format: Format::Binary,
            bytes: Some(&neg_count),
        }),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        TsQuery::decode(RawValue {
            oid: Oid::TSQUERY,
            format: Format::Binary,
            bytes: Some(&neg_count),
        }),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        MultiRangeView::parse(
            MultiRangeLayout::INT4MULTIRANGE,
            RawValue {
                oid: Oid::INT4MULTIRANGE,
                format: Format::Binary,
                bytes: Some(&neg_count),
            }
        ),
        Err(CodecError::Invalid(_))
    ));
    assert!(matches!(
        Vec::<u8>::decode(RawValue {
            oid: Oid::BYTEA,
            format: Format::Text,
            bytes: Some(&[0xff, 0xfe]),
        }),
        Err(CodecError::InvalidUtf8)
    ));
}

#[test]
fn slice_parameters_numeric_view_to_encoded_scaled_numeric_size_and_debug_redaction() {
    use compio_postgres::types::{
        ArrayLayout, ArrayView, BitString, NumericView, ScaledNumeric, TsQuery, TsVector, Uuid,
        encode_scaled_numeric,
    };

    // 1. ScaledNumeric 紧凑 32 字节布局与 Debug 命名/脱敏。
    assert_eq!(size_of::<ScaledNumeric>(), 32);
    let scaled = encode_scaled_numeric(123_456, 2, 64).unwrap();
    let dbg_scaled = format!("{scaled:?}");
    assert!(
        dbg_scaled.starts_with("ScaledNumeric"),
        "ScaledNumeric Debug 必须标识自身类型名：{dbg_scaled}"
    );
    let view = scaled.view();
    let encoded = view.to_encoded(64).unwrap();
    let decoded = NumericView::decode(encoded.raw_value()).unwrap();
    assert_eq!(decoded, view);

    // 2. 一维切片与全文检索类型的零分配 Parameter / TypedParameter 对称转换。
    let u1 = Uuid([0x11; 16]);
    let u2 = Uuid([0x22; 16]);
    let uuids = [u1, u2];
    let p_uuids = Parameter::from(uuids.as_slice());
    assert_eq!(p_uuids.oid(), Oid::UUID_ARRAY);

    let ints = [1_i32, 2, 3];
    assert_eq!(Parameter::from(ints.as_slice()).oid(), Oid::INT4_ARRAY);
    let strs = ["alpha", "beta"];
    assert_eq!(Parameter::from(strs.as_slice()).oid(), Oid::TEXT_ARRAY);
    let bools = [true, false];
    assert_eq!(Parameter::from(bools.as_slice()).oid(), Oid::BOOL_ARRAY);
    let opt_ints: Option<&[i32]> = None;
    let p_null_ints = Parameter::from(opt_ints);
    assert_eq!(p_null_ints.oid(), Oid::INT4_ARRAY);
    assert!(p_null_ints.is_null());

    let tsv = TsVector::Text("'cat':1 'dog':2");
    assert_eq!(Parameter::from(tsv).oid(), Oid::TSVECTOR);
    let tsq = TsQuery::Text("'cat' & 'dog'");
    assert_eq!(Parameter::from(tsq).oid(), Oid::TSQUERY);

    // 3. BitString / ArrayView 等视图类型的 Debug 不泄露原始敏感载荷字节。
    let secret = [0xDE_u8, 0xAD, 0xBE, 0xEF];
    let bits = BitString::new(32, &secret).unwrap();
    let dbg_bits = format!("{bits:?}");
    assert!(!dbg_bits.contains("222") && !dbg_bits.contains("173"));

    let mut arr_buf = Vec::new();
    arr_buf.extend_from_slice(&1_i32.to_be_bytes()); // 维度数 = 1
    arr_buf.extend_from_slice(&0_i32.to_be_bytes()); // 标志位 = 0
    arr_buf.extend_from_slice(&Oid::BYTEA.0.to_be_bytes());
    arr_buf.extend_from_slice(&1_i32.to_be_bytes()); // 元素个数 = 1
    arr_buf.extend_from_slice(&1_i32.to_be_bytes()); // 下界 = 1
    arr_buf.extend_from_slice(&4_i32.to_be_bytes());
    arr_buf.extend_from_slice(&secret);
    let arr_view = ArrayView::parse(
        ArrayLayout {
            oid: Oid::BYTEA_ARRAY,
            element_oid: Oid::BYTEA,
        },
        RawValue {
            oid: Oid::BYTEA_ARRAY,
            format: Format::Binary,
            bytes: Some(&arr_buf),
        },
    )
    .unwrap();
    let dbg_arr = format!("{arr_view:?}");
    assert!(!dbg_arr.contains("222") && !dbg_arr.contains("173"));
}

#[test]
fn encode_bind_exact_columns_row_layout_iter_param_desc_nth_and_slice_array_symmetry() {
    use compio_postgres::{
        Column, ResultFormats, RowLayout, protocol::encode_bind, types::TypedParameter,
    };

    // 1. 公开 protocol::encode_bind 对 ResultFormats::Columns 必须原样编码 R = cols.len()，绝不静默折叠为 R = 1。
    let mut bind_wire = Vec::new();
    let cols_fmt = ResultFormats::Columns(Box::from([Format::Binary, Format::Binary]));
    encode_bind(&mut bind_wire, "", "", &[], &cols_fmt, 128).unwrap();
    // 布局：'B'(1) + len(4) + ""\0(1) + ""\0(1) + param_fmts=0(2) + params=0(2) = 偏移 11 处为结果格式数 R。
    assert_eq!(&bind_wire[11..13], &2_u16.to_be_bytes());
    assert_eq!(&bind_wire[13..17], &[0, 1, 0, 1]);

    // 2. RowLayout::iter() 与 &RowLayout IntoIterator 对称遍历。
    let empty_layout = RowLayout::empty();
    assert_eq!(empty_layout.iter().count(), 0);
    assert_eq!((&empty_layout).into_iter().count(), 0);

    let layout = RowLayout::from_columns(vec![
        Column {
            name: "id".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: Oid::INT4,
            type_size: 4,
            type_modifier: -1,
            format: Format::Binary,
        },
        Column {
            name: "name".into(),
            table_oid: 0,
            column_attr: 0,
            type_oid: Oid::TEXT,
            type_size: -1,
            type_modifier: -1,
            format: Format::Text,
        },
    ]);
    let names_via_iter: Vec<&str> = layout.iter().map(|c| &*c.name).collect();
    let mut names_via_for = Vec::new();
    for col in &layout {
        names_via_for.push(&*col.name);
    }
    assert_eq!(names_via_iter, vec!["id", "name"]);
    assert_eq!(names_via_for, vec!["id", "name"]);

    // 3. ParameterDescriptionIter O(1) nth / nth_back 精确跳转与耗尽熔断。
    let mut pd_payload = Vec::new();
    pd_payload.extend_from_slice(&4_u16.to_be_bytes());
    for oid in [Oid::BOOL, Oid::INT2, Oid::INT4, Oid::INT8] {
        pd_payload.extend_from_slice(&oid.0.to_be_bytes());
    }
    let BackendMessage::ParameterDescription(pd) = parse_backend(Frame {
        tag: b't',
        payload: &pd_payload,
    })
    .unwrap() else {
        panic!("预期 ParameterDescription");
    };
    let mut pd_it = pd.iter();
    assert_eq!(pd_it.nth(1), Some(Oid::INT2));
    assert_eq!(pd_it.len(), 2);
    assert_eq!(pd_it.nth_back(1), Some(Oid::INT4));
    assert_eq!(pd_it.len(), 0);
    assert_eq!(pd_it.next(), None);
    assert_eq!(pd_it.nth_back(0), None);

    // 4. BinaryTsVector / TsLexeme / BinaryTsQuery 只读方法完备性。
    let tsv_raw = b"\0\0\0\x01cat\0\0\x02\0\x01\0\x05";
    let TsVector::Binary(btsv) = TsVector::decode(RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(tsv_raw),
    })
    .unwrap() else {
        panic!("预期 BinaryTsVector");
    };
    assert_eq!(btsv.lexeme_count(), 1);
    assert_eq!(btsv.as_bytes(), tsv_raw);
    let lex = btsv.lexemes().next().unwrap();
    assert_eq!(lex.position_count(), 2);

    // 单节点 BinaryTsQuery：项数 = 1，节点类型 = 1（QI_VAL），权重 = 0，前缀标志 = 0，词位 = "cat\0"。
    let tsq_raw = b"\0\0\0\x01\x01\x00\x00cat\0";
    let TsQuery::Binary(btsq) = TsQuery::decode(RawValue {
        oid: Oid::TSQUERY,
        format: Format::Binary,
        bytes: Some(tsq_raw),
    })
    .unwrap() else {
        panic!("预期 BinaryTsQuery");
    };
    assert_eq!(btsq.item_count(), 1);
    assert_eq!(btsq.len(), 1);
    assert!(!btsq.is_empty());
    assert_eq!(btsq.as_bytes(), tsq_raw);

    // 5. 全套一维切片构造器与 TypedParameter / From 对称性。
    let s_i16 = [1_i16, -2];
    let s_i64 = [10_i64, -20];
    let s_f32 = [1.5_f32, -2.5];
    let s_f64 = [3.5_f64, -4.5];
    let s_bool = [true, false];
    let s_raw_uuid = [[0xAA_u8; 16], [0xBB_u8; 16]];
    let s_cpg_uuid = [Uuid([0x11; 16]), Uuid([0x22; 16])];

    assert_eq!(Parameter::int2_array(&s_i16).oid(), Oid::INT2_ARRAY);
    assert_eq!(Parameter::from(s_i16.as_slice()).oid(), Oid::INT2_ARRAY);
    assert_eq!(
        Parameter::from(Option::<&[i16]>::None).oid(),
        Oid::INT2_ARRAY
    );
    assert_eq!(<&[i64] as TypedParameter>::DEFAULT_OID, Oid::INT8_ARRAY);
    assert_eq!(Parameter::from(s_i64.as_slice()).oid(), Oid::INT8_ARRAY);
    assert_eq!(Parameter::float4_array(&s_f32).oid(), Oid::FLOAT4_ARRAY);
    assert_eq!(Parameter::from(s_f32.as_slice()).oid(), Oid::FLOAT4_ARRAY);
    assert_eq!(Parameter::float8_array(&s_f64).oid(), Oid::FLOAT8_ARRAY);
    assert_eq!(Parameter::from(s_f64.as_slice()).oid(), Oid::FLOAT8_ARRAY);
    assert_eq!(Parameter::bool_array(&s_bool).oid(), Oid::BOOL_ARRAY);
    assert_eq!(
        Parameter::from(s_raw_uuid.as_slice()).oid(),
        Oid::UUID_ARRAY
    );
    assert_eq!(
        Parameter::from_uuid_slice(&s_cpg_uuid).oid(),
        Oid::UUID_ARRAY
    );

    #[cfg(feature = "uuid")]
    {
        let ext_uuids = [
            ::uuid::Uuid::from_bytes([0x33; 16]),
            ::uuid::Uuid::from_bytes([0x44; 16]),
        ];
        let p_ext = Parameter::from(ext_uuids.as_slice());
        assert_eq!(p_ext.oid(), Oid::UUID_ARRAY);
        assert!(Parameter::from(Option::<&[::uuid::Uuid]>::None).is_null());
        let enc_uuids = compio_postgres::types::encode_uuid_array(&ext_uuids, 128).unwrap();
        assert_eq!(enc_uuids.raw_value().oid, Oid::UUID_ARRAY);
    }
}

#[test]
fn tcp_config_socket_option_builders_and_copy_info_column_formats_empty_and_hash() {
    use std::{collections::HashSet, num::NonZeroU32, time::Duration};

    use compio_postgres::{
        AuthenticationPolicy, ConnectionOptions, CopyColumnFormats, CopyInfo, ReceiveMode,
        SendPolicy, SocketBufferPolicy, TcpConfig, TcpKeepalive, TcpNoDelay, TcpOptions,
    };

    let endpoint = ([127, 0, 0, 1], 5432).into();
    let keepalive = TcpKeepalive::new(Duration::from_secs(30))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let rcv_buf = SocketBufferPolicy::RequestBytes(NonZeroU32::new(65_536).unwrap());
    let snd_buf = SocketBufferPolicy::RequestBytes(NonZeroU32::new(32_768).unwrap());

    let cfg = TcpConfig::new(
        endpoint,
        "app_user",
        "app_db",
        AuthenticationPolicy::scram_sha256("secret"),
        TcpOptions::low_latency(),
        ConnectionOptions::internet_service(),
    )
    .with_no_delay(TcpNoDelay::Disabled)
    .with_keepalive(keepalive)
    .with_send_policy(SendPolicy::CoalesceBuffered)
    .with_recv_buffer(rcv_buf)
    .with_send_buffer(snd_buf)
    .with_receive_mode(ReceiveMode::PreferMultishot);

    assert_eq!(cfg.tcp.no_delay, TcpNoDelay::Disabled);
    assert_eq!(cfg.tcp.keepalive, Some(keepalive));
    assert_eq!(cfg.tcp.send_policy, SendPolicy::CoalesceBuffered);
    assert_eq!(cfg.tcp.recv_buffer, rcv_buf);
    assert_eq!(cfg.tcp.send_buffer, snd_buf);
    assert_eq!(cfg.tcp.receive_mode, ReceiveMode::PreferMultishot);
    cfg.validate().unwrap();

    let empty = CopyColumnFormats::empty();
    assert_eq!(empty, CopyColumnFormats::EMPTY);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);

    let info_empty = CopyInfo {
        overall_format: Format::Text,
        column_formats: CopyColumnFormats::empty(),
    };
    let info_inline = CopyInfo {
        overall_format: Format::Binary,
        column_formats: CopyColumnFormats::from([Format::Text, Format::Binary].as_slice()),
    };
    let info_heap = CopyInfo {
        overall_format: Format::Binary,
        column_formats: CopyColumnFormats::from(vec![Format::Binary; 33]),
    };

    let mut set = HashSet::new();
    assert!(set.insert(info_empty.clone()));
    assert!(!set.insert(CopyInfo {
        overall_format: Format::Text,
        column_formats: CopyColumnFormats::EMPTY,
    }));
    assert!(set.insert(info_inline.clone()));
    assert!(set.insert(info_heap.clone()));
    assert_eq!(set.len(), 3);
    assert!(set.contains(&info_empty));
    assert!(set.contains(&info_inline));
    assert!(set.contains(&info_heap));
}

#[test]
fn named_view_iterators_support_debug_clone_and_double_ended_stepping() {
    use compio_postgres::{
        protocol::CopyResponseIter,
        types::{ArrayDimensions, NumericDigits, TsPositions},
    };

    // 1. CopyResponse 与 CopyResponseIter（含零列、多列、双向步进与 IntoIterator）
    let BackendMessage::CopyInResponse(empty_copy) = parse_backend(Frame {
        tag: b'G',
        payload: &[0, 0, 0],
    })
    .unwrap() else {
        panic!("需要 CopyInResponse")
    };
    assert!(empty_copy.is_empty());
    assert_eq!(empty_copy.len(), 0);
    assert_eq!(empty_copy.into_iter().count(), 0);

    let BackendMessage::CopyOutResponse(copy_resp) = parse_backend(Frame {
        tag: b'H',
        payload: &[1, 0, 3, 0, 0, 0, 1, 0, 0],
    })
    .unwrap() else {
        panic!("需要 CopyOutResponse")
    };
    assert!(!copy_resp.is_empty());
    assert_eq!(copy_resp.len(), 3);
    let mut copy_iter: CopyResponseIter<'_> = copy_resp.column_formats();
    assert!(format!("{copy_iter:?}").contains("CopyResponseIter"));
    assert_eq!(
        (&copy_resp).into_iter().collect::<Vec<_>>(),
        vec![Format::Text, Format::Binary, Format::Text]
    );
    assert_eq!(copy_iter.clone().nth(1), Some(Format::Binary));
    assert_eq!(copy_iter.next_back(), Some(Format::Text));
    assert_eq!(copy_iter.nth_back(1), Some(Format::Text));
    assert_eq!(copy_iter.next(), None);

    // 2. ArrayDimensions
    let dims = [
        ArrayDimension {
            len: 2,
            lower_bound: 1,
        },
        ArrayDimension {
            len: 1,
            lower_bound: -3,
        },
    ];
    let elems = [Parameter::from(10_i32), Parameter::from(20_i32)];
    let encoded_arr = encode_array(ArrayLayout::INT4, &dims, &elems, 256).unwrap();
    let arr_view = ArrayView::parse(ArrayLayout::INT4, encoded_arr.raw_value()).unwrap();
    let mut dim_iter: ArrayDimensions<'_> = arr_view.dimensions();
    assert!(format!("{dim_iter:?}").contains("ArrayDimensions"));
    assert_eq!(dim_iter.len(), 2);
    assert_eq!(dim_iter.clone().nth(1), Some(dims[1]));
    assert_eq!(dim_iter.next_back(), Some(dims[1]));
    assert_eq!(dim_iter.nth_back(0), Some(dims[0]));
    assert_eq!(dim_iter.next(), None);

    // 3. NumericDigits
    let encoded_num = encode_numeric_str("123456789012.3456", 256).unwrap();
    let num_view = NumericView::decode(encoded_num.raw_value()).unwrap();
    let mut num_iter: NumericDigits<'_> = num_view.digits();
    assert!(format!("{num_iter:?}").contains("NumericDigits"));
    assert_eq!(num_iter.len(), 4);
    assert_eq!(num_iter.clone().nth(2), Some(9012));
    assert_eq!(num_iter.next_back(), Some(3456));
    assert_eq!(num_iter.nth_back(1), Some(5678));
    assert_eq!(num_iter.next(), Some(1234));
    assert_eq!(num_iter.next(), None);

    // 4. TsPositions
    let ts_payload = [
        0, 0, 0, 1, b'k', b'e', b'y', 0, 0, 3, 0xC0, 0x01, 0x80, 0x02, 0x00, 0x05,
    ];
    let TsVector::Binary(ts_bin) = TsVector::decode(RawValue {
        oid: Oid::TSVECTOR,
        format: Format::Binary,
        bytes: Some(&ts_payload),
    })
    .unwrap() else {
        panic!("需要二进制 TsVector")
    };
    let lexeme = ts_bin.lexemes().next().unwrap();
    let mut pos_iter: TsPositions<'_> = lexeme.positions();
    assert!(format!("{pos_iter:?}").contains("TsPositions"));
    assert_eq!(pos_iter.len(), 3);
    assert_eq!(pos_iter.clone().nth(1), Some((2, 'B')));
    assert_eq!(pos_iter.next_back(), Some((5, 'D')));
    assert_eq!(pos_iter.nth_back(1), Some((1, 'A')));
    assert_eq!(pos_iter.next(), None);
}
