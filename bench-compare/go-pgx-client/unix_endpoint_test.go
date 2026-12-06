// 验证 Go 客户端对 PostgreSQL Unix 域套接字路径、端口与命令行帮助参数的解析规则。
package main

import (
	"bytes"
	"testing"
)

func TestParseUnixEndpoint(t *testing.T) {
	dir, port, err := parseUnixEndpoint("/var/run/postgresql/.s.PGSQL.55432")
	if err != nil {
		t.Fatalf("标准 PostgreSQL 套接字路径解析失败：%v", err)
	}
	if dir != "/var/run/postgresql" || port != 55432 {
		t.Fatalf("解析结果不符：dir=%q port=%d", dir, port)
	}

	dir, port, err = parseUnixEndpoint("/.s.PGSQL.5432")
	if err != nil || dir != "/" || port != 5432 {
		t.Fatalf("根目录套接字路径解析失败：dir=%q port=%d err=%v", dir, port, err)
	}

	dir, port, err = parseUnixEndpoint("/tmp/pg dir/.s.PGSQL.5433")
	if err != nil || dir != "/tmp/pg dir" || port != 5433 {
		t.Fatalf("含空格目录套接字路径解析失败：dir=%q port=%d err=%v", dir, port, err)
	}

	for _, bad := range []string{
		"/tmp/pg.sock",
		"relative/.s.PGSQL.5432",
		"/var/run/postgresql/",
		"/var/run/postgresql/.s.PGSQL.0",
		"/var/run/postgresql/.s.PGSQL.bad",
	} {
		if _, _, err := parseUnixEndpoint(bad); err == nil {
			t.Fatalf("非法路径 %q 应当被拒绝", bad)
		}
	}
}

func TestCheckCLIHelpOrArity(t *testing.T) {
	wantUsage := "用法：compare-pgx [-h | --help | <连接数> <每连接在途> <测量秒数> [预热秒数]]；环境变量见 bench-compare/README.md\n"

	for _, flag := range []string{"-h", "--help"} {
		var stdout, stderr bytes.Buffer
		code, handled := checkCLIHelpOrArity([]string{"compare-pgx", flag}, &stdout, &stderr)
		if !handled || code != 0 || stdout.String() != wantUsage || stderr.Len() != 0 {
			t.Fatalf("独立 %s 处理不符：handled=%v code=%d stdout=%q stderr=%q", flag, handled, code, stdout.String(), stderr.String())
		}
	}

	for _, bad := range [][]string{
		{"compare-pgx"},
		{"compare-pgx", "-h", "1", "1", "1"},
		{"compare-pgx", "1", "1", "--help"},
		{"compare-pgx", "1", "1", "1", "0", "--help"},
		{"compare-pgx", "1", "1", "1", "0", "9"},
	} {
		var stdout, stderr bytes.Buffer
		code, handled := checkCLIHelpOrArity(bad, &stdout, &stderr)
		if !handled || code != 2 || stdout.Len() != 0 || stderr.String() != wantUsage {
			t.Fatalf("错误参数 %v 处理不符：handled=%v code=%d stdout=%q stderr=%q", bad, handled, code, stdout.String(), stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	code, handled := checkCLIHelpOrArity([]string{"compare-pgx", "1", "1", "5"}, &stdout, &stderr)
	if handled || code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("合法四参数不应提前拦截：handled=%v code=%d", handled, code)
	}
}
