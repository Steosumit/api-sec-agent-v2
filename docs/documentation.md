# Before starting the pipeline

Start the omniroute server

```bash
omniroute serve
```

Start the vulnerable machine docker

Adjust paths accordingly

```bash
cd ~/vulnerable_apps/VAMPI
sudo docker run -p 5000:5000 vampi_docker:latest
```


# Web Dashboard

```bash
uv run python main_web.py        # http://localhost:9001
```

# Full CLI run

```bash
MODE=cli uv run python main.py --url http://localhost:5000 --username 'admin' --password 'password'; echo "exit=$?"

# Output saved in a file (have a file at /tmp in linux)
MODE=cli uv run python main.py --url http://localhost:5000 --username 'user' --password 'password' 2>&1 | tee /tmp/output.log; echo "exit=${PIPESTATUS[0]}"
```

# Important Commands

## Test the vulnerable VAMPI app

```bash
BASE=${BASE:-http://localhost:5000}
TOKEN="<auth_token from login below>"

# --- home / db init ---
curl -s "$BASE/"
curl -s "$BASE/createdb"

# --- users (public) ---
curl -s "$BASE/users/v1"
curl -s "$BASE/users/v1/_debug"          # dumps all users incl. passwords
curl -s "$BASE/users/v1/<username>"

# --- register / login ---
curl -s -X POST "$BASE/users/v1/register" -H "Content-Type: application/json" \
  -d '{"username":"alice","email":"alice@example.com","password":"Passw0rd!"}'

curl -s -X POST "$BASE/users/v1/login" -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"Passw0rd!"}'   # -> save auth_token into $TOKEN

# --- books ---
curl -s "$BASE/books/v1"

curl -s -X POST "$BASE/books/v1" -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"book_title":"My Book","secret":"my secret"}'

curl -s "$BASE/books/v1/My%20Book" -H "Authorization: Bearer $TOKEN"   # owner only

# --- user updates (authenticated) ---
curl -s -X PUT "$BASE/users/v1/alice/email" -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" -d '{"email":"new@example.com"}'

curl -s -X PUT "$BASE/users/v1/alice/password" -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" -d '{"password":"NewPassw0rd!"}'

# --- admin only ---
curl -s -X DELETE "$BASE/users/v1/alice" -H "Authorization: Bearer $TOKEN"

```

## Trucate the log files

```bash
find data benchmark/results -type f -name "*.jsonl" -exec truncate -s 0 {} +
```

## Run the benchmark test

```bash
.venv/bin/python benchmark/run_benchmark.py --runs 3 --timeout 900
```

## Evaluate primary findings

```bash
.venv/bin/python benchmark/evaluate_results.py
```

## Evaluate secondary results

```bash
.venv/bin/python benchmark/evaluate_secondary.py
```

## Evaluate non-deterministic outputs with LLM as judge

Before starting the judgement test using the LLM we need to start the opencode server using 

```bash
opencode serve --port 4068
```

You will get a password: xxxx

```bash
JUDGE_PASSWORD=xxxx .venv/bin/python benchmark/judge_nondeterministic.py --repeats 3
```