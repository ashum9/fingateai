# SessionBench Evaluation Summary Table (400 Trials: 4 Models × 2 Conditions × 10 Tasks × 5 Trials)

| Model | Condition | L1 Pass (k=2) | L2 Pass (k=3) | L3 Pass (k=4..5) | Mean Pass (`pass@1`) | `pass@5` | `pass^5` (5/5 Reliable) | Partial Credit | Avg Latency | Cost / 50-Trial Run |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `claude-3-5-sonnet-20241022` | Condition A (`no_tools`) | 100.0% | 70.0% | 25.0% | **58.0%** | 100.0% | **30.0%** | 79.9% | 3.52s | $0.48 |
| `claude-3-5-sonnet-20241022` | Condition B (`with_python_tool`) | 100.0% | 100.0% | 80.0% | **92.0%** | 100.0% | **60.0%** | 95.6% | 5.26s | $0.66 |
| `gpt-4o` | Condition A (`no_tools`) | 90.0% | 55.0% | 15.0% | **46.0%** | 80.0% | **10.0%** | 76.2% | 2.88s | $0.35 |
| `gpt-4o` | Condition B (`with_python_tool`) | 100.0% | 95.0% | 70.0% | **86.0%** | 100.0% | **50.0%** | 92.6% | 4.30s | $0.47 |
| `gemini-2.5-pro` | Condition A (`no_tools`) | 100.0% | 65.0% | 25.0% | **56.0%** | 100.0% | **20.0%** | 79.6% | 3.24s | $0.17 |
| `gemini-2.5-pro` | Condition B (`with_python_tool`) | 100.0% | 100.0% | 75.0% | **90.0%** | 100.0% | **60.0%** | 94.1% | 4.75s | $0.23 |
| `gpt-4o-mini` | Condition A (`no_tools`) | 50.0% | 15.0% | 0.0% | **16.0%** | 40.0% | **0.0%** | 69.2% | 1.81s | $0.02 |
| `gpt-4o-mini` | Condition B (`with_python_tool`) | 80.0% | 55.0% | 25.0% | **48.0%** | 100.0% | **0.0%** | 78.8% | 2.60s | $0.03 |
