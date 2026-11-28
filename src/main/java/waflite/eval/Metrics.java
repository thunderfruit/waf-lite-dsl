package waflite.eval;

/** Confusion matrix and the metrics derived from it (RF-11). A zero denominator gives 0. */
public record Metrics(int tp, int fp, int tn, int fn) {

    public double tpr() {
        return ratio(tp, tp + fn);
    }

    public double fpr() {
        return ratio(fp, fp + tn);
    }

    public double precision() {
        return ratio(tp, tp + fp);
    }

    public double f1() {
        double p = precision();
        double r = tpr();
        return p + r == 0 ? 0 : 2 * p * r / (p + r);
    }

    private static double ratio(int a, int b) {
        return b == 0 ? 0 : (double) a / b;
    }
}
