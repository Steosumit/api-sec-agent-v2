# Web Dashboard

```bash
uv run python main_web.py        # http://localhost:9001
```

# Full CLI run

```bash
MODE=cli uv run python main.py --url http://localhost:5000 --username 'admin' --password 'password'; echo "exit=$?"

# Output saved in a file (have a file at /tmp in linux)
MODE=cli uv run python main.py --url http://localhost:5000 --username 'admin' --password 'password' 2>&1 | tee /tmp/output.log; echo "exit=${PIPESTATUS[0]}"
```
