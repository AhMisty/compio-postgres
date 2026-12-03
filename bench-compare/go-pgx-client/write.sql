UPDATE "cpg_bench_tx" SET "bal" = ("cpg_bench_tx"."bal" + $1), "ver" = ("cpg_bench_tx"."ver" + $2) WHERE ("cpg_bench_tx"."id" = $3) RETURNING "cpg_bench_tx"."bal", "cpg_bench_tx"."ver"
