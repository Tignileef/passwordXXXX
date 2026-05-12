# -*- coding: utf-8 -*-

import itertools
import multiprocessing
import os
import queue
import time
import zipfile
import zlib
from datetime import datetime


# 암호 탐색에 사용할 기본 설정값입니다.
CHARSET = '0123456789abcdefghijklmnopqrstuvwxyz'
PASSWORD_LENGTH = 6
PROGRESS_STEP = 10000
STATUS_INTERVAL = 5.0
ZIP_FILE_NAME = 'emergency_storage_key.zip'
PASSWORD_FILE_NAME = 'password.txt'


# zip 파일 안에서 실제 암호 확인에 사용할 첫 번째 파일을 찾습니다.
def _get_target_member(zip_file):
    for member in zip_file.infolist():
        if not member.is_dir():
            return member
    return None


# 전달받은 암호로 zip 내부 파일을 끝까지 읽어 암호가 맞는지 검사합니다.
def _is_correct_password(zip_file, member, password):
    try:
        encoded_password = password.encode('utf-8')
        with zip_file.open(member, pwd=encoded_password) as locked_file:
            while locked_file.read(8192):
                pass
        return True
    except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
        return False


# 지정한 접두사(prefix)로 시작하는 6자리 암호 후보를 순서대로 만듭니다.
def _make_passwords(prefix):
    tail_length = PASSWORD_LENGTH - len(prefix)

    for tail in itertools.product(CHARSET, repeat=tail_length):
        yield prefix + ''.join(tail)


# 진행 시간을 보기 좋게 출력하기 위해 초 단위 문자열로 변환합니다.
def _format_seconds(seconds):
    return f'{seconds:.2f}s'


# 현재까지의 반복 횟수와 실행 시간을 화면에 출력합니다.
def _print_status(started_at, attempt_count):
    elapsed = time.perf_counter() - started_at
    print(
        f'attempts: {attempt_count:,}, elapsed: {_format_seconds(elapsed)}',
        flush=True,
    )


# 찾은 암호를 password.txt 파일로 저장합니다.
def _save_password(password_file_name, password):
    try:
        with open(password_file_name, 'w', encoding='utf-8') as password_file:
            password_file.write(password + '\n')
    except OSError as error:
        print(f'failed to save password: {error}')
        return False

    return True


# zip 파일이 존재하고, 검사할 파일이 들어 있는지 미리 확인합니다.
def _validate_zip_file(zip_file_name):
    try:
        with zipfile.ZipFile(zip_file_name) as zip_file:
            if _get_target_member(zip_file) is None:
                print('zip file has no file to check.')
                return False
    except FileNotFoundError:
        print(f'zip file not found: {zip_file_name}')
        return False
    except zipfile.BadZipFile:
        print(f'invalid zip file: {zip_file_name}')
        return False
    except OSError as error:
        print(f'failed to open zip file: {error}')
        return False

    return True


# 단일 프로세스로 모든 암호 후보를 하나씩 검사합니다.
def _unlock_zip_single(zip_file_name, started_at):
    attempt_count = 0
    last_status_at = time.perf_counter()

    try:
        with zipfile.ZipFile(zip_file_name) as zip_file:
            member = _get_target_member(zip_file)

            for password_tuple in itertools.product(
                CHARSET,
                repeat=PASSWORD_LENGTH,
            ):
                password = ''.join(password_tuple)
                attempt_count += 1

                if _is_correct_password(zip_file, member, password):
                    return password, attempt_count

                now = time.perf_counter()
                if now - last_status_at >= STATUS_INTERVAL:
                    _print_status(started_at, attempt_count)
                    last_status_at = now
    except OSError as error:
        print(f'failed while reading zip file: {error}')
    except zipfile.BadZipFile:
        print(f'invalid zip file: {zip_file_name}')

    return None, attempt_count


# 병렬 처리를 위해 첫 글자 목록을 프로세스 수만큼 나눕니다.
def _split_prefixes(worker_count):
    groups = [[] for _ in range(worker_count)]

    for index, prefix in enumerate(CHARSET):
        groups[index % worker_count].append(prefix)

    return [group for group in groups if group]


# 각 프로세스가 맡은 접두사 범위의 암호를 검사합니다.
def _password_worker(
    zip_file_name,
    prefixes,
    result_queue,
    progress_queue,
    stop_event,
):
    attempt_count = 0

    try:
        with zipfile.ZipFile(zip_file_name) as zip_file:
            member = _get_target_member(zip_file)

            for prefix in prefixes:
                for password in _make_passwords(prefix):
                    # 다른 프로세스가 암호를 찾으면 현재 작업을 멈춥니다.
                    if stop_event.is_set():
                        progress_queue.put(attempt_count)
                        attempt_count = 0
                        return

                    attempt_count += 1

                    # 암호가 맞으면 결과를 전달하고 모든 프로세스에게 중지를 알립니다.
                    if _is_correct_password(zip_file, member, password):
                        result_queue.put(password)
                        stop_event.set()
                        progress_queue.put(attempt_count)
                        attempt_count = 0
                        return

                    # 일정 횟수마다 진행 횟수를 메인 프로세스로 보냅니다.
                    if attempt_count >= PROGRESS_STEP:
                        progress_queue.put(attempt_count)
                        attempt_count = 0
    except (OSError, zipfile.BadZipFile) as error:
        result_queue.put(None)
        print(f'worker error: {error}')
    finally:
        if attempt_count:
            progress_queue.put(attempt_count)


# 프로세스들이 보내온 진행 횟수를 모두 모아 합산합니다.
def _drain_progress(progress_queue):
    attempt_count = 0

    while True:
        try:
            attempt_count += progress_queue.get_nowait()
        except queue.Empty:
            break

    return attempt_count


# 여러 프로세스를 사용해 암호 후보를 나누어 검사합니다.
def _unlock_zip_parallel(zip_file_name, started_at):
    cpu_count = os.cpu_count() or 1
    worker_count = min(cpu_count, len(CHARSET))
    context = multiprocessing.get_context('spawn')
    result_queue = context.Queue()
    progress_queue = context.Queue()
    stop_event = context.Event()
    processes = []
    attempt_count = 0
    password = None
    last_status_at = time.perf_counter()

    # 각 프로세스에게 서로 다른 접두사 묶음을 맡깁니다.
    for prefixes in _split_prefixes(worker_count):
        process = context.Process(
            target=_password_worker,
            args=(
                zip_file_name,
                prefixes,
                result_queue,
                progress_queue,
                stop_event,
            ),
        )
        process.start()
        processes.append(process)

    # 프로세스 상태를 확인하면서 진행 상황과 성공 결과를 수집합니다.
    while any(process.is_alive() for process in processes):
        attempt_count += _drain_progress(progress_queue)

        try:
            password = result_queue.get_nowait()
            stop_event.set()
            break
        except queue.Empty:
            pass

        now = time.perf_counter()
        if now - last_status_at >= STATUS_INTERVAL:
            _print_status(started_at, attempt_count)
            last_status_at = now

        time.sleep(0.1)

    stop_event.set()

    # 남아 있는 프로세스를 정리해 프로그램이 깔끔하게 종료되도록 합니다.
    for process in processes:
        process.join(timeout=1)
        if process.is_alive():
            process.terminate()
            process.join()

    attempt_count += _drain_progress(progress_queue)

    if password is None:
        try:
            password = result_queue.get_nowait()
        except queue.Empty:
            password = None

    return password, attempt_count


# zip 암호 해제를 실행하는 메인 함수입니다.
def unlock_zip(
    zip_file_name=ZIP_FILE_NAME,
    password_file_name=PASSWORD_FILE_NAME,
    use_parallel=True,
):
    start_time = datetime.now()
    started_at = time.perf_counter()
    password = None
    attempt_count = 0

    print(f'start time: {start_time:%Y-%m-%d %H:%M:%S}')

    if not _validate_zip_file(zip_file_name):
        return None

    # 기본값은 더 빠른 병렬 검사 방식입니다.
    if use_parallel:
        password, attempt_count = _unlock_zip_parallel(zip_file_name, started_at)
    else:
        password, attempt_count = _unlock_zip_single(zip_file_name, started_at)

    _print_status(started_at, attempt_count)

    if password is None:
        print('password not found.')
        return None

    if _save_password(password_file_name, password):
        print(f'password found: {password}')
        print(f'password saved: {password_file_name}')

    return password


# 파일을 직접 실행했을 때만 암호 해제를 시작합니다.
if __name__ == '__main__':
    unlock_zip()
