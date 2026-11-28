package waflite.sql;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SqlParserTest {

    private static boolean ok(String q) {
        return SqlSyntax.analyze(q).valid();
    }

    @Test
    @DisplayName("UT-SQL-001 [RF-08] SELECT with WHERE and UNION parses")
    void ut_sql_001() {
        assertTrue(ok("SELECT * FROM users WHERE id = 1 AND name = 'a'"));
        assertTrue(ok("select a, b from t where x > 3 or not y <> 2 order by a limit 5"));
        assertTrue(ok("SELECT 1 UNION SELECT username, password FROM users"));
        assertTrue(ok("SELECT 1 UNION ALL SELECT 2"));
        assertFalse(ok("SELECT FROM"));
    }

    @Test
    @DisplayName("UT-SQL-002 [RF-08] INSERT, UPDATE and DELETE parse")
    void ut_sql_002() {
        assertTrue(ok("INSERT INTO t (a, b) VALUES (1, 'x')"));
        assertTrue(ok("UPDATE t SET a = 1, b = 'y' WHERE id = 3"));
        assertTrue(ok("DELETE FROM t WHERE id = 3"));
        assertTrue(ok("DROP TABLE users"));
        assertFalse(ok("INSERT t VALUES"));
    }

    @Test
    @DisplayName("UT-SQL-003 [RF-08] comments and stacked queries are recognized")
    void ut_sql_003() {
        assertTrue(ok("SELECT/**/1/**/FROM/**/t"));
        assertTrue(ok("SELECT 1 -- trailing comment"));
        assertTrue(ok("SELECT 1 # hash comment\n"));
        assertTrue(ok("SELECT 1; DROP TABLE t;"));
        assertFalse(ok("SELECT 'unterminated"));
        assertFalse(ok("SELECT 1 /* open"));
    }
}
