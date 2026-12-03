// 验证 Go 客户端对 PostgreSQL Unix 域套接字路径与端口的解析规则。
package main

import "testing"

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
