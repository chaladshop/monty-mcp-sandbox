"""Clean deterministic analytics snippet permitted by monty-mcp-sandbox."""
import math
import statistics

scores = [92, 88, 95, 91, 99, 86]
mean_score = statistics.mean(scores)
stdev_score = statistics.pstdev(scores)
result = {
    "count": len(scores),
    "mean": round(mean_score, 2),
    "pstdev": round(stdev_score, 2),
    "rms": round(math.sqrt(sum(s * s for s in scores) / len(scores)), 2),
}
result
