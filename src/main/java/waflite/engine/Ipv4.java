package waflite.engine;

/** Minimal IPv4 and CIDR matching. IPv6 is out of scope: anything that is not dotted IPv4 never matches. */
final class Ipv4 {
    private Ipv4() {
    }

    static long parse(String ip) {
        if (ip == null) {
            return -1;
        }
        String[] p = ip.split("\\.");
        if (p.length != 4) {
            return -1;
        }
        long v = 0;
        for (String s : p) {
            try {
                int o = Integer.parseInt(s);
                if (o < 0 || o > 255) {
                    return -1;
                }
                v = v * 256 + o;
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return v;
    }

    /** @param rule "10.0.0.1" or "10.0.0.0/8" */
    static boolean matches(String rule, String clientIp) {
        long client = parse(clientIp);
        if (client < 0) {
            return false;
        }
        int slash = rule.indexOf('/');
        long base = parse(slash < 0 ? rule : rule.substring(0, slash));
        int prefix = slash < 0 ? 32 : Integer.parseInt(rule.substring(slash + 1));
        long mask = prefix == 0 ? 0 : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        return (client & mask) == (base & mask);
    }
}
