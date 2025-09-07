# ast-as-a-judge

### Overview
- **Environment ID**: `ast-as-a-judge`
- **Short description**: Evaluates LLM security analysis capabilities by comparing against Bandit static analysis tool findings
- **Tags**: security, static-analysis, code-analysis, ast, bandit

### Datasets
- **Primary dataset(s)**: `wambosec/insecure-code-snippets-text` - Python code snippets with security vulnerabilities
- **Source links**: [HuggingFace Dataset](https://huggingface.co/datasets/wambosec/insecure-code-snippets-text)
- **Split sizes**: Variable (configurable via `max_samples` parameter)

### Task
- **Type**: Single-turn
- **Parser**: Custom parser for `\boxed{ANSWER: ...}` format
- **Rubric overview**: 
  - Judge-based content evaluation (90% weight): OpenAI judge compares LLM analysis with Bandit findings
  - Format compliance (10% weight): Ensures proper `\boxed{ANSWER: ...}` formatting

### Quickstart
Run an evaluation with default settings:

```bash
uv run vf-eval ast-as-a-judge
```

Configure model and sampling:

```bash
uv run vf-eval ast-as-a-judge -m gpt-4o-mini -n 20 -r 3 -t 1024 -T 0.7 -a '{"max_samples": 50}'
```

Notes:
- Requires Bandit to be installed: `pip install bandit`
- Uses OpenAI API for judge evaluation (requires `OPENAI_API_KEY`)
- Use `-a` / `--env-args` to pass environment-specific configuration as a JSON object

### Environment Arguments

| Arg | Type | Default | Description |
| --- | ---- | ------- | ----------- |
| `dataset_split` | str | `"train"` | Dataset split to use for evaluation |
| `size` | int | `50` | Number of samples to evaluate |
| `max_samples` | int | `None` | Maximum samples to analyze (passed to Bandit analysis) |

### Metrics

| Metric | Meaning |
| ------ | ------- |
| `reward` | Weighted combination of judge score (0.9) and format compliance (0.1) |
| `judge_reward` | OpenAI judge evaluation of LLM vs Bandit analysis similarity (0-1) |
| `format_reward` | Binary reward for proper `\boxed{ANSWER: ...}` formatting (0 or 1) |
