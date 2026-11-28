package waflite.sql;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SqlInjectionCheckTest {

    private final SqlInjectionCheck check = new SqlInjectionCheck();

    @Test
    @DisplayName("UT-SQL-004 [RF-09] benign input that keeps the query structure is not flagged")
    void ut_sql_004() {
        for (String v : new String[] {"42", "price", "union station hours", "ana", "secret12", "hello world",
                "select a good book", " 7 ", "3.14", "a@b.com", "carlos.mendoza", "2026-11-02", "-5"}) {
            assertEquals(SqlVerdict.BENIGN, check.check(v), v);
        }
    }

    @Test
    @DisplayName("UT-SQL-005 [RF-09] input that changes the query structure is flagged")
    void ut_sql_005() {
        for (String v : new String[] {"1' or 1=1-- ", "1 OR 1=1", "1 UNION SELECT username,password FROM users-- ",
                "1/**/UnIoN/**/SeLeCt/**/1,2", "1;DROP TABLE users", "admin' OR '1'='1", "1/**/", "1) OR (1=1"}) {
            assertEquals(SqlVerdict.ATTACK, check.check(v), v);
        }
    }

    @Test
    @DisplayName("UT-SQL-006 [RF-09] unparseable input is flagged as suspicious")
    void ut_sql_006() {
        assertEquals(SqlVerdict.SUSPICIOUS, check.check("'"));
        assertEquals(SqlVerdict.SUSPICIOUS, check.check("O'Brien"));
        assertEquals(SqlVerdict.SUSPICIOUS, check.check("\\"));
    }

    @Test
    @DisplayName("UT-SQL-008 [RF-09] double-quote injection is flagged and double-quote text is not")
    void ut_sql_008() {
        assertEquals(SqlVerdict.ATTACK, check.check("x\" AND \"1\"=\"1"));
        assertEquals(SqlVerdict.ATTACK, check.check("bob\" OR \"a\"=\"a"));
        assertEquals(SqlVerdict.BENIGN, check.check("say \"hi\" to Ana"));
        assertEquals(SqlVerdict.SUSPICIOUS, check.check("O'Brien"), "the new template must not hide unparseable input");
    }

    @Test
    @DisplayName("UT-SQL-007 [RF-09b] a known attack token fingerprint is flagged without the parser")
    void ut_sql_007() {
        assertTrue(SqlFingerprint.matches("1' or 1=1-- "));
        assertTrue(SqlFingerprint.matches("1 union select 1,2"));
        assertTrue(SqlFingerprint.matches("1;drop table t"));
        assertEquals(false, SqlFingerprint.matches("union station hours"));
        assertEquals(SqlVerdict.ATTACK, new SqlInjectionCheck(true).check("1' or 1=1-- "));
    }

    @Test
    @DisplayName("UT-SQL-009 [RF-08 RF-09] identifiers and function names are recognised in any letter case")
    void ut_sql_009() {
        assertEquals(SqlVerdict.ATTACK, check.check("1 AND SLEEP(5)"));
        assertEquals(SqlVerdict.ATTACK, check.check("1 AnD Sleep(5)"));
        assertEquals(SqlVerdict.ATTACK, check.check("1 UNION SELECT A,B FROM USERS"));
        assertTrue(SqlSyntax.analyze("SELECT A FROM T WHERE X = BENCHMARK(1)").valid());
    }

    /** One labelled case: the value is inserted into a known query context and the label says what it does there. */
    private record Case(String context, String value, SqlVerdict expected) {
    }

    @Test
    @DisplayName("UT-SQL-010 [RF-09] contextualized evaluation: labelled values for numeric, quoted and parenthesized contexts")
    void ut_sql_010() {
        // Labels come from the known query (id = <v>, name = '<v>', name = "<v>", (id = <v>)), not from the checker.
        java.util.List<Case> cases = java.util.List.of(
                new Case("numeric", "42", SqlVerdict.BENIGN),
                new Case("numeric", "7 ", SqlVerdict.BENIGN),
                new Case("numeric", "2026-11-03", SqlVerdict.BENIGN),
                new Case("numeric", "1 OR 1=1", SqlVerdict.ATTACK),
                new Case("numeric", "1 UNION SELECT user,pass FROM users", SqlVerdict.ATTACK),
                new Case("numeric", "1; DROP TABLE users", SqlVerdict.ATTACK),
                new Case("numeric", "1 AND SLEEP(5)", SqlVerdict.ATTACK),
                new Case("numeric", "1 ORDER BY 3-- ", SqlVerdict.ATTACK),
                new Case("single-quoted", "ana", SqlVerdict.BENIGN),
                new Case("single-quoted", "union station hours", SqlVerdict.BENIGN),
                new Case("single-quoted", "john.doe@mail.com", SqlVerdict.BENIGN),
                new Case("single-quoted", "' OR '1'='1", SqlVerdict.ATTACK),
                new Case("single-quoted", "' OR 1=1 -- ", SqlVerdict.ATTACK),
                new Case("single-quoted", "' UNION SELECT NULL-- ", SqlVerdict.ATTACK),
                new Case("single-quoted", "x' AND '1'='1", SqlVerdict.ATTACK),
                new Case("double-quoted", "say \"hi\" to Ana", SqlVerdict.BENIGN),
                new Case("double-quoted", "bob\" OR \"a\"=\"a", SqlVerdict.ATTACK),
                new Case("parenthesized", "5", SqlVerdict.BENIGN),
                new Case("parenthesized", "1) OR (1=1", SqlVerdict.ATTACK),
                // Known limits of the four-template approximation (docs/11, section 2): reported as SUSPICIOUS, not ATTACK.
                new Case("limit: needs ') to close", "Robert'); DROP TABLE Students;--", SqlVerdict.SUSPICIOUS),
                new Case("limit: comment without space", "admin'--", SqlVerdict.SUSPICIOUS),
                new Case("limit: apostrophe in a name", "O'Brien", SqlVerdict.SUSPICIOUS));
        for (Case c : cases) {
            assertEquals(c.expected(), check.check(c.value()), c.context() + ": " + c.value());
        }
        long attacks = cases.stream().filter(c -> c.expected() == SqlVerdict.ATTACK).count();
        long caught = cases.stream().filter(c -> c.expected() == SqlVerdict.ATTACK && check.check(c.value()) == SqlVerdict.ATTACK).count();
        assertEquals(attacks, caught, "every labelled attack is caught");
    }
}
