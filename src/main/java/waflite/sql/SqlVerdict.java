package waflite.sql;

/** Outcome of the injection check for one user value (RF-09). */
public enum SqlVerdict {
    /** The value stays inside one literal in every query that parses. */
    BENIGN,
    /** The value changes the structure of a query that parses. */
    ATTACK,
    /** The value makes the query unparseable in every context. */
    SUSPICIOUS
}
