package waflite.ast;

/** Source or destination address of a rule: {@code any}, an IPv4 address or a CIDR block. */
public record Address(Kind kind, String text, int line, int column) {

    public enum Kind { ANY, IPV4, CIDR }

    public static Address any(int line, int column) {
        return new Address(Kind.ANY, "any", line, column);
    }
}
