#!/usr/bin/env python3

import argparse
import hashlib
import itertools
import os
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import bcrypt
except ImportError:
    bcrypt = None

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError
except ImportError:
    PasswordHasher = None
    VerifyMismatchError = Exception

if os.name == "nt":
    os.system("")

def detect_algo(h: str) -> str:
    h = h.strip()
    if h.startswith("$argon2"):
        return "argon2"
    if h.startswith("$2a$") or h.startswith("$2b$") or h.startswith("$2y$"):
        return "bcrypt"
    if len(h) == 40 and all(c in string.hexdigits for c in h):
        return "sha1"
    if len(h) == 32 and all(c in string.hexdigits for c in h):
        return "md5"
    raise ValueError(f"Не удалось определить алгоритм по хешу: {h}")



def make_checker(algo: str, target_hash: str):
    target_hash = target_hash.strip()

    if algo == "sha1":
        target = target_hash.lower()

        def check(pwd: str) -> bool:
            return hashlib.sha1(pwd.encode("utf-8")).hexdigest() == target
        return check

    if algo == "md5":
        target = target_hash.lower()

        def check(pwd: str) -> bool:
            return hashlib.md5(pwd.encode("utf-8")).hexdigest() == target
        return check

    if algo == "bcrypt":
        if bcrypt is None:
            raise RuntimeError("Установите пакет bcrypt: pip install bcrypt")
        target_bytes = target_hash.encode("utf-8")

        def check(pwd: str) -> bool:
            try:
                return bcrypt.checkpw(pwd.encode("utf-8"), target_bytes)
            except ValueError:
                return False
        return check

    if algo == "argon2":
        if PasswordHasher is None:
            raise RuntimeError("Установите пакет argon2-cffi: pip install argon2-cffi")
        ph = PasswordHasher()

        def check(pwd: str) -> bool:
            try:
                ph.verify(target_hash, pwd)
                return True
            except VerifyMismatchError:
                return False
            except Exception:
                return False
        return check

    raise ValueError(f"Неизвестный алгоритм: {algo}")



def iter_candidates(charset: str, min_len: int, max_len: int):
    for length in range(min_len, max_len + 1):
        for tup in itertools.product(charset, repeat=length):
            yield "".join(tup)


def _total_candidates(charset: str, min_len: int, max_len: int) -> int:
    n = len(charset)
    return sum(n ** L for L in range(min_len, max_len + 1))



def crack(check, charset, min_len, max_len,
          num_threads=1, timeout=None,
          report_every=1.0,
          update_every=200, flush_every=5000,
          use_ansi=True):
    """
    Возвращает (найденный_пароль | None, число_проверок, затраченное_время).
    """
    stop_event = threading.Event()
    start = time.time()

    total_space = _total_candidates(charset, min_len, max_len)

    counter = {"n": 0}
    current = {i: "" for i in range(num_threads)}
    local_counts = {i: 0 for i in range(num_threads)}
    lock = threading.Lock()

    def worker(offset):
        local = 0
        idx = 0
        for pwd in iter_candidates(charset, min_len, max_len):
            if stop_event.is_set():
                break
            if idx % num_threads == offset:
                local += 1
                if local % update_every == 0:
                    with lock:
                        current[offset] = pwd
                        local_counts[offset] = local
                if check(pwd):
                    stop_event.set()
                    with lock:
                        counter["n"] += local
                        current[offset] = pwd
                        local_counts[offset] = local
                    return pwd
                if local % flush_every == 0:
                    with lock:
                        counter["n"] += local
                    local = 0
                if timeout is not None and (time.time() - start) > timeout:
                    break
            idx += 1
        with lock:
            counter["n"] += local
            current[offset] = ""
            local_counts[offset] = local
        return None

    def reporter():
        last_n = 0
        last_t = start
        first = True
        block_lines = num_threads + 3  # разделитель + заголовок + N воркеров + пустая строка-хвост
        while not stop_event.is_set():
            time.sleep(report_every)
            with lock:
                n = counter["n"]
                snapshot = dict(current)
                locals_snapshot = dict(local_counts)
            now = time.time()
            dt = now - last_t
            inst_rate = (n - last_n) / dt if dt > 0 else 0
            avg_rate = n / (now - start + 1e-9)
            if avg_rate > 0 and total_space > 0:
                remaining = max(total_space - n, 0)
                eta = remaining / avg_rate
                eta_str = f"{eta:,.0f} с" if eta < 3600 else f"{eta / 3600:.2f} ч"
            else:
                eta_str = "—"

            header = "-" * 72
            progress = (
                f"[progress] {now - start:6.1f} с | "
                f"{n:,}/{total_space:,} | "
                f"{inst_rate:,.0f} х/с (сред. {avg_rate:,.0f}) | "
                f"ETA {eta_str}"
            )
            worker_lines = []
            for i in range(num_threads):
                cand = snapshot.get(i, "")
                lc = locals_snapshot.get(i, 0)
                disp = cand if len(cand) <= 24 else cand[:21] + "..."
                worker_lines.append(f"  worker-{i}: '{disp}'  (локально {lc:,})")

            if use_ansi:
                if not first:
                    # курсор стоит на строке под блоком — поднимаемся ровно на высоту блока
                    sys.stderr.write(f"\033[{block_lines}A")
                first = False
                # печатаем каждую строку с \n и очисткой до конца
                sys.stderr.write("\033[K" + header + "\n")
                sys.stderr.write("\033[K" + progress + "\n")
                for line in worker_lines:
                    sys.stderr.write("\033[K" + line + "\n")
                # хвостовая пустая строка — чтобы курсор ушёл под блок
                sys.stderr.write("\033[K\n")
            else:
                sys.stderr.write(header + "\n")
                sys.stderr.write(progress + "\n")
                for line in worker_lines:
                    sys.stderr.write(line + "\n")
            sys.stderr.flush()
            last_n, last_t = n, now

    use_ansi = bool(use_ansi and sys.stderr.isatty())
    reporter_thread = threading.Thread(target=reporter, daemon=True)
    reporter_thread.start()

    found = None
    try:
        with ThreadPoolExecutor(max_workers=num_threads) as ex:
            futures = [ex.submit(worker, i) for i in range(num_threads)]
            for f in as_completed(futures):
                res = f.result()
                if res and found is None:
                    found = res
                    stop_event.set()
    finally:
        stop_event.set()
        reporter_thread.join(timeout=2)

    # после завершения репортёра — перевод строки, чтобы финальный вывод не склеился
    if use_ansi:
        sys.stderr.write("\n")

    elapsed = time.time() - start
    with lock:
        total = counter["n"]
    return found, total, elapsed



BENCHMARK = {
    "SHA-1": [
        ("лёгкий",        "7c4a8d09ca3762af61e59520943dc26494f8941b"),
        ("средний",       "d0be2dc421be4fcd0172e5afceea3970e2f3d940"),
        ("сложный",       "666846867fc5e0a46a7afc53eb8060967862f333"),
        ("очень сложный", "6e157c5da4410b7e9de85f5c93026b9176e69064"),
    ],
    "MD5": [
        ("лёгкий",        "e10adc3949ba59abbe56e057f20f883e"),
        ("средний",       "1f3870be274f6c49b3e31a0c6728957f"),
        ("сложный",       "77892341aa9dc66e97f5c248782b5d92"),
        ("очень сложный", "686e697538050e4664636337cc3b834f"),
    ],
    "bcrypt": [
        ("лёгкий",        "$2a$10$z4u9ZkvopUiiytaNX7wfGedy9Lu2ywUxwYpbsAR5YBrAuUs3YGXdi"),
        ("средний",       "$2a$10$26GB/T2/6aTsMkTjCgqm/.JP8SUjr32Bhfn9m9smtDiIwM4QIt2ze"),
        ("сложный",       "$2a$10$Q9M0vLLrE4/nu/9JEMXFTewB3Yr9uMdIEZ1Sgdk1NQTjHwLN0asfi"),
        ("очень сложный", "$2a$10$yZBadi8Szw0nItV2g96P6eqctI2kbG/.mb0uD/ID9tlof0zpJLLL2"),
    ],
    "Argon2": [
        ("лёгкий",        "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$PUF5UxxoUY++mMekkQwFurL0ZsTtB7lelO23zcyZQ0c"),
        ("средний",       "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$HYQwRUw9VcfkvqkUQ5ppyYPom6f/ro3ZCXYznhrYZw4"),
        ("сложный",       "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$9asGA7Xv3vQBz7Yyh4/Ntw0GQgOg8R6OWolOfRETrEg"),
        ("очень сложный", "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$+smq45/czydGj0lYNdZVXF++FOXJwrkXt6VUIcEauvo"),
    ],
}


def algo_key(algo_name: str) -> str:
    if algo_name == "SHA-1":
        return "sha1"
    if algo_name == "MD5":
        return "md5"
    if algo_name == "bcrypt":
        return "bcrypt"
    if algo_name == "Argon2":
        return "argon2"
    raise ValueError(algo_name)


def run_benchmark(charset, min_len, max_len, threads, timeout):
    print("=" * 78)
    print(f"Charset ({len(charset)} симв.): {charset}")
    print(f"Длина: {min_len}..{max_len}, потоков: {threads}, timeout: {timeout}s")
    print("=" * 78)

    results = []
    for algo_name, items in BENCHMARK.items():
        algo = algo_key(algo_name)
        print(f"\n--- {algo_name} ---")
        for label, h in items:
            try:
                check = make_checker(algo, h)
            except RuntimeError as e:
                print(f"  [{label}] пропуск: {e}")
                continue

            if algo in ("bcrypt", "argon2"):
                upd, flush = 1, 1
            else:
                upd, flush = 200, 5000

            pwd, tried, elapsed = crack(
                check, charset, min_len, max_len,
                num_threads=threads, timeout=timeout,
                update_every=upd, flush_every=flush,
                use_ansi=False,  # в benchmark — обычный построчный вывод
            )

            if pwd is not None:
                status = f"НАЙДЕН: {pwd!r}"
            elif timeout is not None and elapsed >= timeout - 0.5:
                status = "TIMEOUT"
            else:
                status = "не найден в заданном диапазоне"

            rate = tried / elapsed if elapsed > 0 else 0
            print(f"  [{label:<14}] {status:<40} "
                  f"t={elapsed:8.3f}s  tried={tried:>12,}  {rate:>10,.0f} х/с")
            results.append((algo_name, label, status, elapsed, tried, rate))

    print("\n" + "=" * 78)
    print("СВОДНАЯ ТАБЛИЦА")
    print("=" * 78)
    print(f"{'Алгоритм':<10} {'Пароль':<16} {'Результат':<30} "
          f"{'Время,с':>10} {'Попыток':>14} {'х/с':>12}")
    for r in results:
        print(f"{r[0]:<10} {r[1]:<16} {r[2]:<30} {r[3]:>10.3f} {r[4]:>14,} {r[5]:>12,.0f}")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Учебный брутфорсер (практика 3)")
    ap.add_argument("-H", "--hash", help="Целевой хеш")
    ap.add_argument("--algo", choices=["sha1", "md5", "bcrypt", "argon2"],
                    help="Алгоритм (по умолчанию определяется автоматически)")
    ap.add_argument("--charset", default=string.ascii_lowercase + string.digits,
                    help="Набор символов (по умолчанию a-z0-9)")
    ap.add_argument("--min-len", type=int, default=1)
    ap.add_argument("--max-len", type=int, default=6)
    ap.add_argument("-t", "--threads", type=int, default=1,
                    help="Число потоков/воркеров (1 = однопоточно)")
    ap.add_argument("--timeout", type=float, default=None,
                    help="Таймаут в секундах на один хеш")
    ap.add_argument("--report-every", type=float, default=1.0,
                    help="Как часто обновлять блок прогресса (сек)")
    ap.add_argument("--no-ansi", action="store_true",
                    help="Отключить обновление блока на месте (построчный вывод)")
    ap.add_argument("--benchmark", action="store_true",
                    help="Прогнать все хеши из задания")
    args = ap.parse_args()

    if args.benchmark:
        run_benchmark(args.charset, args.min_len, args.max_len,
                      args.threads, args.timeout)
        return

    if not args.hash:
        ap.error("Укажите --hash <hash> или --benchmark")

    algo = args.algo or detect_algo(args.hash)
    print(f"Алгоритм: {algo}", file=sys.stderr)
    check = make_checker(algo, args.hash)

    if algo in ("bcrypt", "argon2"):
        upd, flush = 1, 1
    else:
        upd, flush = 200, 5000

    pwd, tried, elapsed = crack(
        check, args.charset, args.min_len, args.max_len,
        num_threads=args.threads, timeout=args.timeout,
        report_every=args.report_every,
        update_every=upd, flush_every=flush,
        use_ansi=not args.no_ansi,
    )

    rate = tried / elapsed if elapsed > 0 else 0
    if pwd is not None:
        print(f"\n[+] ПАРОЛЬ НАЙДЕН: {pwd!r}")
    else:
        print("\n[-] Пароль не найден (или таймаут)")
    print(f"[i] Проверено: {tried:,}")
    print(f"[i] Время: {elapsed:.3f} с")
    print(f"[i] Скорость: {rate:,.0f} хеш/с")


if __name__ == "__main__":
    main()
