"""Bounded independent compiler runs for development negative controls only.

No proof result is reused. Every file retains the owned transport, original
60-second compiler deadline, exact diagnostics and invocation receipt.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextvars import copy_context
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import threading

from sylph_tr.verification.lean_kernel_client import LeanKernelError


@dataclass
class PendingNegative:
    result: dict
    diagnostic: str | None = None

    def __bool__(self):
        raise RuntimeError('negative compiler result has not been resolved')


class NegativeControlBatch:
    def __init__(self, tool, search_path):
        self.tool, self.search_path = tool, search_path
        self.pending = []

    def enqueue(self, source):
        source = Path(source)
        result = {}
        self.pending.append((source, hashlib.sha256(source.read_bytes()).hexdigest(), result))
        return result

    @staticmethod
    def expect(result, diagnostic=None):
        return PendingNegative(result, diagnostic)

    def finish(self, row):
        stop = threading.Event()
        workers = min(8, os.cpu_count() or 1, max(1, len(self.pending)))

        def compile_one(item):
            source, digest, _ = item
            try:
                result = self.tool.run([str(source)], search_path=self.search_path,
                                       timeout=60, cancelled=stop.is_set)
            except BaseException as error:
                source.with_suffix('.execution.json').write_text(json.dumps({
                    'source_sha256':digest, 'error_type':type(error).__name__,
                    'error':str(error), 'execution':getattr(error,'execution',None)},indent=2),encoding='utf-8')
                raise
            recorded = {'command':result.args, 'return_code':result.returncode,
                        'stdout':result.stdout, 'stderr':result.stderr, 'execution':result.execution}
            source.with_suffix('.execution.json').write_text(json.dumps({
                'source_sha256':digest, **recorded},indent=2),encoding='utf-8')
            if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
                raise ValueError('negative-control source changed while compiling')
            if result.returncode not in (0, 1) or (result.returncode == 1 and 'error:' not in result.stdout):
                raise LeanKernelError(f'transport/abnormal exit is not a negative compiler proof: code={result.returncode}; evidence={source.with_suffix(".execution.json")}',
                                      status='abnormal_exit', execution=result.execution)
            return recorded

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(copy_context().run, compile_one, item):item for item in self.pending}
            try:
                for future in as_completed(futures):
                    futures[future][2].update(future.result())
            except BaseException:
                stop.set()
                for future in futures:
                    future.cancel()
                raise

        def resolve(value):
            if isinstance(value, PendingNegative):
                result = value.result
                return result['return_code'] != 0 and (value.diagnostic is None or value.diagnostic in result['stdout'])
            if isinstance(value, dict):
                for key, child in list(value.items()):
                    value[key] = resolve(child)
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    value[index] = resolve(child)
            return value

        resolve(row)
        row['negative_execution_policy'] = {'workers':workers, 'compiler_process_calls':len(self.pending),
            'per_compiler_timeout_seconds':60, 'proof_result_reuse':False,
            'scope':'independent owned runs; outer caller deadlines are unchanged'}
        self.pending.clear()
