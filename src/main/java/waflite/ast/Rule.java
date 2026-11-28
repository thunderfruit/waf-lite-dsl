package waflite.ast;

import java.util.List;

/** One detection rule. A null port means any port. */
public record Rule(Action action, String protocol, Address source, Port sourcePort, Address destination,
                   Port destinationPort, List<Option> options, int line, int column) {
}
