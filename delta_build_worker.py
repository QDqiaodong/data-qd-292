"""Fresh-interpreter worker: build a symbol delta and measure peak RSS growth.

Usage:
    python3 -I delta_build_worker.py BASE_CAT BASE_BODY TARGET_CAT TARGET_BODY \
        DESTINATION MANIFEST_JSON BUILD

The RSS baseline is taken immediately before the two archive catalogs are
opened; the peak is read right after ``build_symbol_delta`` returns, so the
reported delta covers exactly the archive-open + build window.
"""
import hashlib
import json
import os
import resource
import sys
from pathlib import Path

# Running under -I keeps cwd off sys.path; add this script's directory so the
# sibling symbols module is importable regardless of the launch directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from symbols import _catalog_identity, build_symbol_delta


def current_rss_kib():
    # Linux: /proc/self/statm reports resident set size in pages.
    with open('/proc/self/statm') as stream:
        pages = int(stream.read().split()[1])
    return pages * (os.sysconf('SC_PAGE_SIZE') // 1024)


def main():
    (base_cat_path, base_body_path, target_cat_path, target_body_path,
     destination, manifest_path, build) = sys.argv[1:8]

    # Baseline taken immediately before the two archive catalogs are opened;
    # the peak window closes right after build_symbol_delta returns.
    baseline = current_rss_kib()
    baseline_max = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    base_catalog = Path(base_cat_path).read_bytes()
    target_catalog = Path(target_cat_path).read_bytes()
    # File-backed readers: the bodies (each ~30 MiB) stay on disk and only
    # the 16 KiB catalog ranges pass through resident memory.
    base_fd = os.open(base_body_path, os.O_RDONLY)
    target_fd = os.open(target_body_path, os.O_RDONLY)

    class Ledger:
        def __init__(self, fd):
            self.fd = fd
            self.calls = []

        def __call__(self, offset, count):
            self.calls.append((offset, count))
            data = os.pread(self.fd, count, offset)
            if len(data) != count:
                raise OSError('short body read')
            return data

    base_ledger = Ledger(base_fd)
    target_ledger = Ledger(target_fd)

    delta = build_symbol_delta(
        (build, base_catalog, base_ledger),
        (build, target_catalog, target_ledger), destination)

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    end_current = current_rss_kib()
    _, base_parsed = _catalog_identity(base_catalog)
    _, target_parsed = _catalog_identity(target_catalog)
    report = {
        'rss_growth_kib': end_current - baseline,
        'rss_peak_growth_kib': max(peak - baseline_max,
                                   end_current - baseline),
        'rss_baseline_kib': baseline,
        'rss_end_kib': end_current,
        'base_range_reads': len(base_ledger.calls),
        'target_range_reads': len(target_ledger.calls),
        'base_ranges_declared': len(base_parsed.lengths),
        'target_ranges_declared': len(target_parsed.lengths),
        'base_each_once': sorted(base_ledger.calls)
        == sorted(zip(base_parsed.offsets, base_parsed.lengths)),
        'target_each_once': sorted(target_ledger.calls)
        == sorted(zip(target_parsed.offsets, target_parsed.lengths)),
        'destination_bytes': Path(destination).stat().st_size,
        'literal_bytes': sum(row[1] for row in delta['literals']),
        'literal_count': len(delta['literals']),
        'base_digest': delta['base'],
        'target_digest': delta['target'],
        'base_catalog_sha256': hashlib.sha256(base_catalog).hexdigest(),
        'target_catalog_sha256': hashlib.sha256(target_catalog).hexdigest(),
    }
    Path(manifest_path).write_text(json.dumps(delta))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
