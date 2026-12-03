-- 在专用基准库内由数据库管理员执行。发压角色只读取最低 TLS 版本这一项受限设置。
BEGIN;
GRANT pg_checkpoint TO cpg;
GRANT CREATE ON SCHEMA public TO cpg;

CREATE SCHEMA IF NOT EXISTS cpg_bench_admin AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA cpg_bench_admin FROM PUBLIC;
CREATE OR REPLACE FUNCTION cpg_bench_admin.tls_minimum() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
    RETURN pg_catalog.current_setting('ssl_min_protocol_version');
REVOKE ALL ON FUNCTION cpg_bench_admin.tls_minimum() FROM PUBLIC;
GRANT USAGE ON SCHEMA cpg_bench_admin TO cpg;
GRANT EXECUTE ON FUNCTION cpg_bench_admin.tls_minimum() TO cpg;
COMMIT;
