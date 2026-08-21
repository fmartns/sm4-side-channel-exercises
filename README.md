# SM4 side channels: Python exercises

Optional exercises for the blog post on SM4 table-lookup side channels,
Flush+Reload, and recovering a key from observed cache behavior.

SM4 itself ships ready in `side_channel.py` (names aligned with OpenSSL's
`crypto/sm4/sm4.c`). You implement the small attack pieces indicated in each
notebook exercise. Tests live in the same file.

Every exercise has an automated test. Move on only when the test passes.

This is a teaching lab in your process. It is not a guide to attack other
systems.

## What you implement

1. `cache_line`
2. `fastest_line`
3. `welch_t`
4. `rk_byte_candidates`
5. `indices_to_word`

Then run the ready pipeline (`test_detect_leakage`, `test_recover_password`).

## Setup

```bash
git clone https://github.com/fmartns/sm4-side-channel-exercises.git
cd sm4-side-channel-exercises
python3 -m venv .venv
```

Activate the virtual environment:

```bash
# Linux or macOS
source .venv/bin/activate

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Open the notebook:

```bash
jupyter notebook sm4_side_channel_exercises.ipynb
```

For the Portuguese blog post, use `sm4_side_channel_exercises_pt_br.ipynb`.

## How to work through the exercises

1. Read the matching section of the blog post up to the **Exercise** block.
2. Open the notebook at the exercise you are on (Exercises 1-7).
3. Implement the code in the cell below the instructions.
4. Run the test cell (the same cell calls `run(...)`).
5. Move on only when all tests pass.
6. Do **not** `reload(side_channel)` between exercises 1 and 7 (later cells need earlier functions).

If you get stuck, check `answers.py` only after trying on your own.

## License

Free to use for study.
