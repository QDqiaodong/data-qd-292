#!/usr/bin/env python3
"""三卷离线符号恢复 —— 验收演示（Python 3.9+ 标准库）。

运行：``python3 -B protected_demo.py``（在本目录）。

脚本用真实 ``pack_export`` 生成合成归档，调用新增的
``protect_archive`` / ``ProtectedSymbolLookup`` 走完任务验收的全部场景，
并用仅依赖公开 ``routes()`` 的独立枚举核对额度优化结果，最后以简短中文
打印实际卷长、两组额度的入选位置与分卷请求字节、片段故障前后状态与账本。
任何断言失败都会以非零状态退出。
"""
import itertools
import tempfile
from pathlib import Path

from demo import write_export
from symbols import ProtectedSymbolLookup, pack_export, protect_archive

BUILD = 'prot-3'
NAMES_PER_RANGE = 31
NAME_BYTES = 511
RANGE_LEN = NAMES_PER_RANGE * (2 + NAME_BYTES)  # 15,903
LIMIT_MAX = 192 << 10

STATUS_CN = {
    'resolved': '交付',
    'symbol gap': '目录空洞',
    'symbols unavailable': '不可恢复',
    'over budget': '超额未选',
}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def build_three_fixture(root, build=BUILD):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    names = {}
    for i in range(3 * NAMES_PER_RANGE):
        segment, within = divmod(i, NAMES_PER_RANGE)
        prefix = 'seg%d-%02d-' % (segment, within)
        name = prefix + 'x' * (NAME_BYTES - len(prefix))
        names[i] = name
        rows.append([i * 10_000, i * 10_000 + 256, name])
    source = root / 'export.json'
    body = root / 'orig.body'
    write_export(source, build, rows)
    catalog = pack_export(build, source, body)
    volumes_dir = root / 'volumes'
    layout = protect_archive(build, catalog, body, volumes_dir)
    paths = [volumes_dir / ('volume-%d.bin' % v) for v in range(3)]
    return {
        'root': root, 'build': build, 'catalog': catalog, 'layout': layout,
        'source': source, 'body': body, 'volumes_dir': volumes_dir,
        'volume_paths': paths, 'names': names,
        'body_length': body.stat().st_size,
    }


class FileReader:
    """按卷文件实际读取并记账；可对一个目标 (offset,count) 注入故障。"""

    def __init__(self, path, mode='ok', target=None):
        self.path = Path(path)
        self.mode = mode
        self.target = target
        self.calls = []

    def __call__(self, offset, count):
        self.calls.append((offset, count))
        with self.path.open('rb') as stream:
            stream.seek(offset)
            data = stream.read(count)
        if self.target is not None and (offset, count) == self.target:
            if self.mode == 'short':
                return data[:count - 1]
            if self.mode == 'bad':
                chunk = bytearray(data)
                chunk[0] ^= 0xFF
                return bytes(chunk)
            if self.mode == 'oserror':
                raise OSError('volume read failed (injected)')
        return data


def make_readers(fx, offline=(), fault=None):
    readers = []
    for v in range(3):
        if v in offline:
            readers.append(None)
        else:
            mode, target = fault if fault else ('ok', None)
            readers.append(FileReader(fx['volume_paths'][v], mode, target))
    return readers


def ledger_bytes(readers):
    return [sum(count for _o, count in r.calls) if r is not None else 0
            for r in readers]


def compact_statuses(frames):
    return '[' + ' '.join(
        {'resolved': 'R', 'symbol gap': 'G',
         'symbols unavailable': 'U', 'over budget': 'O'}[f[0]]
        for f in frames) + ']'


def reference_plan(lookup, requests, readers, limits):
    """独立暴力枚举：只使用公开 routes()，逐掩码 × 路径组合核对裁决。"""
    n = len(requests)
    info = []
    for offset, critical in requests:
        routes = lookup.routes(offset)
        if not routes:
            info.append(('gap', None, critical, ()))
            continue
        online = tuple(path for path in routes
                       if all(readers[frag[0]] is not None for frag in path))
        if not online:
            info.append(('unavailable', routes, critical, ()))
        else:
            info.append(('candidate', routes, critical, online))
    candidates = [p for p, row in enumerate(info) if row[0] == 'candidate']
    best = None
    for mask in range(1 << len(candidates)):
        selected = [candidates[i] for i in range(len(candidates))
                    if (mask >> i) & 1]
        bits = tuple(1 if p in selected else 0 for p in range(n))
        select_key = (sum(info[p][2] for p in selected), len(selected), bits)
        if not selected:
            if best is None or select_key > best[0]:
                best = (select_key, [0, 0, 0], selected)
            continue
        groups, group_order = {}, []
        for position in selected:
            key = info[position][1]
            if key not in groups:
                groups[key] = info[position][3]
                group_order.append(key)
        best_alloc = None
        for assignment in itertools.product(*(groups[k] for k in group_order)):
            ledger = [0, 0, 0]
            seen = set()
            for path in assignment:
                for identity in path:
                    if identity not in seen:
                        seen.add(identity)
                        ledger[identity[0]] += identity[2]
            if any(ledger[v] > limits[v] for v in range(3)):
                continue
            alloc_key = (sum(ledger), tuple(sorted(seen)))
            if best_alloc is None or alloc_key < best_alloc[0]:
                best_alloc = (alloc_key, ledger)
        if best_alloc is None:
            continue
        if best is None or select_key > best[0]:
            best = (select_key, best_alloc[1], selected)
    _key, ledger, selected = best
    selected_set = set(selected)
    expected = []
    for position, row in enumerate(info):
        if row[0] == 'gap':
            expected.append('symbol gap')
        elif row[0] == 'unavailable':
            expected.append('symbols unavailable')
        elif position in selected_set:
            expected.append('resolved')
        else:
            expected.append('over budget')
    return expected, ledger, selected


def print_batch_table(requests, frames, title):
    print('  ' + title)
    for i, (req, frame) in enumerate(zip(requests, frames)):
        name = frame[1]
        name_preview = (name[:18] + '…') if len(name) > 19 else name
        print('    #%d off=%-8d crit=%-5s -> %-20s disp=%-4d %s'
              % (i, req[0], str(req[1]), frame[0], frame[2],
                 ('name=' + name_preview) if name else ''))


def main():
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    try:
        print('=' * 78)
        print('三卷离线事故符号交付 · 验收演示（标准库 / 合成数据）')
        print('=' * 78)

        # ---- 1. 主夹具：真实 pack_export，三个 15,903 字节逻辑范围 ----
        fx = build_three_fixture(root / 'accept-main')
        sizes = [p.stat().st_size for p in fx['volume_paths']]
        n_body = fx['body_length']
        cap = (2 * (n_body + RANGE_LEN) + 2) // 3
        print('\n[1] 存放归档与实际卷长')
        print('  真实 pack_export：93 个符号 = 3 段 × 31 条；名称均为 511 字节')
        print('  每逻辑范围长度 = %d（=31×(2+511)），N=%d，最长 L=%d'
              % (RANGE_LEN, n_body, RANGE_LEN))
        print('  上限：单卷 ≤ ceil(2(N+L)/3) = %d；三卷合计 ≤ 2N = %d'
              % (cap, 2 * n_body))
        print('  实际卷长：volume-0=%d  volume-1=%d  volume-2=%d'
              % (sizes[0], sizes[1], sizes[2]))
        print('  三卷合计=%d（≤ %d）；布局字节=%d（≤ 2 MiB）'
              % (sum(sizes), 2 * n_body, len(fx['layout'])))
        check(max(sizes) <= cap and sum(sizes) <= 2 * n_body, '卷长上限')
        check(len(fx['layout']) <= 2 << 20, '布局 ≤2MiB')

        # 验收要求：保存目录与布局后移除原 JSON 和正文，只凭卷打开查询。
        fx['source'].unlink()
        fx['body'].unlink()
        check(not fx['source'].exists() and not fx['body'].exists(), '移除原文件')
        lookup = ProtectedSymbolLookup(BUILD, fx['catalog'], fx['layout'])
        print('  已删除 export.json 与 orig.body；'
              'ProtectedSymbolLookup 仅绑定 catalog+layout，读者按卷文件提供')

        three = [(123, True), (360_123, True), (720_123, True)]
        three_names = [fx['names'][0], fx['names'][36], fx['names'][72]]

        # ---- 2. 依次声明每一卷离线，高额度核对三段交付 ----
        print('\n[2] 依次令单卷离线，另两卷额度各 %d KiB' % (LIMIT_MAX // 1024))
        for offline in range(3):
            readers = make_readers(fx, offline=(offline,))
            frames = lookup.resolve(three, readers=readers,
                                    byte_limits=(LIMIT_MAX,) * 3)
            ledger = ledger_bytes(readers)
            check([f[0] for f in frames] == ['resolved'] * 3,
                  '离线卷%d 三段均交付' % offline)
            check([f[1] for f in frames] == three_names, '离线卷%d 名称正确' % offline)
            check([f[2] for f in frames] == [123] * 3, '位移正确')
            check(ledger[offline] == 0, '离线卷零请求')
            print('  离线 volume-%d：状态%s 位移%s 各卷实际请求字节=%s'
                  % (offline, compact_statuses(frames),
                     [f[2] for f in frames], ledger))

        # ---- 3. 卷2离线 + 两组同总额度 ----
        main_batch = [
            (123, True), (360_123, True), (720_123, True),
            (123, False), (70_123, False), (510_123, False),
            (870_123, False), (500, False),
        ]
        print('\n[3] volume-2 离线；主批次覆盖三段/重复帧/同段不同符号/'
              '关键帧/同分取舍/目录空洞')
        quota_groups = [
            ('A 均衡额度', (15_904, 15_904, 0),
             [0, 1, 3, 4, 5], [15_902, 15_904, 0]),
            ('B 集中额度', (7_952, 23_856, 0),
             [0, 3, 4], [7_951, 7_952, 0]),
        ]
        group_results = {}
        for label, limits, expect_selected, expect_ledger in quota_groups:
            readers = make_readers(fx, offline=(2,))
            frames = lookup.resolve(main_batch, readers=readers,
                                   byte_limits=limits)
            ledger = ledger_bytes(readers)
            ref_status, ref_ledger, ref_selected = reference_plan(
                lookup, main_batch, readers, limits)
            selected = [i for i, f in enumerate(frames)
                        if f[0] == 'resolved']
            print('\n  额度组 %s byte_limits=%s（幸存两卷总和=%d）'
                  % (label, limits[:2], limits[0] + limits[1]))
            print_batch_table(main_batch, frames, '逐帧结果')
            print('    resolve 入选(交付)位置 = %s' % selected)
            print('    公开 routes 独立枚举入选位置 = %s（一致=%s）'
                  % (sorted(ref_selected),
                     selected == sorted(ref_selected)))
            print('    各卷实际请求字节 = %s；独立枚举账本 = %s（一致=%s）'
                  % (ledger, list(ref_ledger), ledger == list(ref_ledger)))
            for v in range(3):
                check(ledger[v] <= limits[v], '卷%d 不超额度' % v)
            check(selected == expect_selected, label + ' 入选位置')
            check(ledger == expect_ledger, label + ' 账本')
            check([f[0] for f in frames] == ref_status, label + ' 与枚举一致')
            group_results[label] = (frames, ledger, readers)

        # ---- 4. 同分取舍的请求顺序变体 ----
        print('\n[4] 真实同分取舍：额度 B 下 R1/R2 各自可交付但无法同时')
        tie_limits = (7_952, 23_856, 0)
        for label, batch, winner in (
                ('顺序 [R1帧(pos0), R2帧(pos1)]',
                 [(360_123, True), (720_123, True)], 0),
                ('顺序 [R2帧(pos0), R1帧(pos1)]',
                 [(720_123, True), (360_123, True)], 0)):
            readers = make_readers(fx, offline=(2,))
            frames = lookup.resolve(batch, readers=readers,
                                   byte_limits=tie_limits)
            ledger = ledger_bytes(readers)
            ref_status, _ref_led, ref_sel = reference_plan(
                lookup, batch, readers, tie_limits)
            print('  %s -> 状态%s 交付位置=%s 账本=%s 枚举=%s'
                  % (label, compact_statuses(frames),
                     [i for i, f in enumerate(frames) if f[0] == 'resolved'],
                     ledger, ref_status))
            check([f[0] for f in frames] == ref_status, '顺序变体与枚举一致')
            check(frames[winner][0] == 'resolved'
                  and frames[1 - winner][0] == 'over budget', '最早位置裁决')

        # ---- 5. 片段故障隔离（用健康查询的实际账本选受损片段）----
        print('\n[5] 片段读取故障隔离（沿用额度组 A 批次与额度）')
        healthy_readers = make_readers(fx, offline=(2,))
        healthy_frames = lookup.resolve(main_batch, readers=healthy_readers,
                                       byte_limits=(15_904, 15_904, 0))
        healthy_ledger = ledger_bytes(healthy_readers)
        target_volume = 0
        target = healthy_readers[target_volume].calls[0]
        print('  故障前健康状态 %s；健康账本各卷字节=%s'
              % (compact_statuses(healthy_frames), healthy_ledger))
        print('  从健康实际读取账本选取受损片段：volume-%d 片段 (offset=%d,'
              ' count=%d)，即 R0 选中路径的首片段'
              % (target_volume, target[0], target[1]))
        fault_expect = [
            'symbols unavailable', 'resolved', 'over budget',
            'symbols unavailable', 'symbols unavailable', 'resolved',
            'over budget', 'symbol gap']
        for mode, cn in (('short', '短读'), ('bad', '等长损坏'),
                         ('oserror', 'OSError')):
            readers = make_readers(fx, offline=(2,),
                                   fault=(mode, target) if mode != 'ok' else None)
            # 只让目标所在卷使用故障读者，其余卷正常。
            readers[target_volume] = FileReader(
                fx['volume_paths'][target_volume], mode, target)
            frames = lookup.resolve(main_batch, readers=readers,
                                   byte_limits=(15_904, 15_904, 0))
            ledger = ledger_bytes(readers)
            statuses = [f[0] for f in frames]
            print('  故障[%s] %-8s 状态 %s 账本字节=%s 目标请求已计费=%s'
                  % (mode, cn, compact_statuses(frames), ledger,
                     target in readers[target_volume].calls))
            print('      R0 三帧(pos 0,3,4)=%s；R1 两帧(pos 1,5)=%s；'
                  '落选 R2(pos 2,6)=%s；空洞 pos7=%s'
                  % ([statuses[i] for i in (0, 3, 4)],
                     [statuses[i] for i in (1, 5)],
                     [statuses[i] for i in (2, 6)], statuses[7]))
            check(statuses == fault_expect, mode + ' 故障隔离结果')
            check(target in readers[target_volume].calls, mode + ' 失败计费')
            check(frames[1][1] == fx['names'][36]
                  and frames[5][1] == fx['names'][51], '其他范围照常交付')
            check([frames[i][0] for i in (2, 6)] == ['over budget'] * 2,
                  '落选结果不变')
        restored = make_readers(fx, offline=(2,))
        restored_frames = lookup.resolve(main_batch, readers=restored,
                                         byte_limits=(15_904, 15_904, 0))
        print('  移除故障后            状态 %s 账本字节=%s（恢复原结果=%s）'
              % (compact_statuses(restored_frames), ledger_bytes(restored),
                 [f[0] for f in restored_frames]
                 == [f[0] for f in healthy_frames]
                 and [f[1] for f in restored_frames]
                 == [f[1] for f in healthy_frames]))
        check([f[0] for f in restored_frames]
              == [f[0] for f in healthy_frames], '故障恢复')

        # ---- 6. 只有一卷在线：无全在线路径 vs 目录空洞 ----
        print('\n[6] 仅 volume-0 在线的降级变体')
        one_batch = [(123, True), (360_123, True), (720_123, True), (500, False)]
        one_readers = [FileReader(fx['volume_paths'][0]), None, None]
        one_frames = lookup.resolve(one_batch, readers=one_readers,
                                    byte_limits=(LIMIT_MAX,) * 3)
        via_routes = []
        for off, _c in one_batch[:3]:
            routes = lookup.routes(off)
            online = [p for p in routes
                      if all(one_readers[frag[0]] is not None for frag in p)]
            via_routes.append(len(online))
        print('  公开 routes 中三范围的全在线路径数=%s（本布局每条路径都跨两卷）'
              % via_routes)
        print('  结果状态 %s（前三个符号帧应为 symbols unavailable，'
              '末位空洞仍为 symbol gap）' % compact_statuses(one_frames))
        check([f[0] for f in one_frames]
              == ['symbols unavailable'] * 3 + ['symbol gap'], '单卷在线')

        # ---- 7. 源正文破坏 -> 拒绝存放且目标目录不出现 ----
        print('\n[7] 源正文损坏后重新存放')
        edge = build_three_fixture(root / 'accept-edge')
        corrupted = edge['body'].with_suffix('.corrupt.body')
        data = bytearray(edge['body'].read_bytes())
        data[10_000] ^= 0xFF
        corrupted.write_bytes(bytes(data))
        corrupt_dest = root / 'corrupt-volumes'
        try:
            protect_archive(edge['build'], edge['catalog'], corrupted,
                            corrupt_dest)
            raise AssertionError('损坏正文应被拒绝')
        except ValueError as exc:
            print('  翻转正文一个字节 -> ValueError: %s' % exc)
        check(not corrupt_dest.exists(), '失败时目标目录不得出现')

        # 已有目标目录保留内容
        taken = root / 'taken-dir'
        taken.mkdir()
        sentinel = taken / 'keep.txt'
        sentinel.write_bytes(b'preserve')
        try:
            protect_archive(edge['build'], edge['catalog'], edge['body'], taken)
            raise AssertionError('已存在目标应拒绝')
        except ValueError as exc:
            print('  目标目录已存在 -> ValueError: %s；哨兵内容=%r'
                  % (exc, sentinel.read_bytes()))
        check(sentinel.read_bytes() == b'preserve', '已有目标内容保留')

        # ---- 8. 空归档与 65,536 符号大归档的大小边界与一卷离线 ----
        print('\n[8] 空归档与 65,536 符号合成归档')
        empty_root = root / 'empty'
        empty_root.mkdir()
        empty_json = empty_root / 'e.json'
        empty_body = empty_root / 'e.body'
        write_export(empty_json, 'empty-1', [])
        empty_catalog = pack_export('empty-1', empty_json, empty_body)
        empty_dest = empty_root / 'vols'
        empty_layout = protect_archive('empty-1', empty_catalog, empty_body,
                                       empty_dest)
        empty_sizes = [p.stat().st_size for p in
                       sorted(empty_dest.glob('volume-*.bin'))]
        empty_lookup = ProtectedSymbolLookup('empty-1', empty_catalog,
                                             empty_layout)
        empty_frames = empty_lookup.resolve(
            [(0, True)], readers=[None, None, None], byte_limits=(0, 0, 0))
        print('  空归档：卷长=%s，routes(0)=%s，resolve=%s'
              % (empty_sizes, empty_lookup.routes(0), empty_frames))
        check(empty_sizes == [0, 0, 0] and empty_frames[0][0] == 'symbol gap',
              '空归档边界')

        big_root = root / 'big'
        big_root.mkdir()
        symbols = 65_536
        big_rows = [[i * 600, i * 600 + 400, ('sym_%05d_' % i) + 'x' * 240]
                    for i in range(symbols)]
        big_json = big_root / 'big.json'
        big_body = big_root / 'big.body'
        write_export(big_json, 'big-protected', big_rows)
        big_catalog = pack_export('big-protected', big_json, big_body)
        big_dest = big_root / 'big-vols'
        big_layout = protect_archive('big-protected', big_catalog, big_body,
                                    big_dest)
        big_paths = [big_dest / ('volume-%d.bin' % v) for v in range(3)]
        big_sizes = [p.stat().st_size for p in big_paths]
        big_n = big_body.stat().st_size
        big_cap = (2 * (big_n + 16_380) + 2) // 3
        big_lookup = ProtectedSymbolLookup('big-protected', big_catalog,
                                          big_layout)
        pcs = [i * 600 + 100 for i in
               (0, 1, 500, 1000, 20_000, 40_000, 60_000, 65_535)]
        big_batch = [(pc, False) for pc in pcs]
        big_readers = make_readers(
            {'volume_paths': big_paths}, offline=(2,))
        big_frames = big_lookup.resolve(big_batch, readers=big_readers,
                                        byte_limits=(LIMIT_MAX,) * 3)
        big_ledger = ledger_bytes(big_readers)
        ref_status, ref_ledger, ref_selected = reference_plan(
            big_lookup, big_batch, big_readers, (LIMIT_MAX,) * 3)
        max_frag = max(count for r in big_readers if r is not None
                       for _o, count in r.calls)
        print('  大归档：符号=%d，正文 N=%d，单卷上限=%d'
              % (symbols, big_n, big_cap))
        print('  实际卷长=%s' % big_sizes)
        print('  合计=%d ≤ 2N=%d；每卷 ≤ 上限：%s；布局=%d B'
              % (sum(big_sizes), 2 * big_n,
                 all(s <= big_cap for s in big_sizes), len(big_layout)))
        print('  volume-2 离线读取 8 个远距离范围：状态=%s，位移集合=%s'
              % (compact_statuses(big_frames),
                 sorted({f[2] for f in big_frames})))
        print('  名称抽样：%s … %s'
              % (big_frames[0][1][:24], big_frames[-1][1][:24]))
        print('  各卷实际请求字节=%s；独立枚举=%s（一致=%s）；最大片段=%d ≤16384'
              % (big_ledger, list(ref_ledger),
                 big_ledger == list(ref_ledger), max_frag))
        check(all(f[0] == 'resolved' and f[2] == 100 for f in big_frames),
              '大归档远距读取')
        check([f[0] for f in big_frames] == ref_status
              and big_ledger == list(ref_ledger), '大归档枚举一致')
        check(all(s <= big_cap for s in big_sizes)
              and sum(big_sizes) <= 2 * big_n, '大归档大小边界')

        # ---- 9. 误配目录 / 整批不读 / 无效请求 ----
        print('\n[9] 误配与输入校验')
        other_json = root / 'other.json'
        other_body = root / 'other.body'
        write_export(other_json, BUILD, [[0, 16, 'different']])
        other_catalog = pack_export(BUILD, other_json, other_body)
        tampered_layout = bytearray(fx['layout'])
        tampered_layout[20] ^= 0xFF  # header catalog-binding digest field
        mismatch_cases = [
            ('同构建不同目录',
             lambda: ProtectedSymbolLookup(BUILD, other_catalog, fx['layout'])),
            ('不同构建',
             lambda: ProtectedSymbolLookup('other-build', fx['catalog'],
                                           fx['layout'])),
            ('布局被篡改',
             lambda: ProtectedSymbolLookup(BUILD, fx['catalog'],
                                           bytes(tampered_layout))),
        ]
        for label, construct in mismatch_cases:
            try:
                construct()
                raise AssertionError(label + ' 应拒绝')
            except ValueError as exc:
                print('  %s -> ValueError: %s' % (label, exc))

        no_calls = []

        def guarded_reader(offset, count):
            no_calls.append((offset, count))
            return b''

        try:
            lookup.resolve([(123, True), (360_123, 1)],
                          readers=[guarded_reader] * 3,
                          byte_limits=(0, 0, 0))
            raise AssertionError('非法 critical 应拒绝')
        except ValueError as exc:
            print('  最后一项请求非法（critical=1）-> ValueError: %s' % exc)
        check(no_calls == [], '整批校验前不得调用读者')
        try:
            lookup.resolve([(123, True)], readers=[guarded_reader] * 3,
                          byte_limits=(True, 0, 0))
            raise AssertionError('布尔额度应拒绝')
        except ValueError as exc:
            print('  额度使用布尔 True -> ValueError: %s' % exc)
        check(no_calls == [], '参数校验失败不得调用读者')

        print('\n' + '=' * 78)
        print('全部验收场景通过：卷长边界、逐卷离线恢复、两组额度最优裁决、')
        print('顺序同分裁决、三类片段故障隔离与计费、单卷在线降级、损坏拒绝、')
        print('空/65536 归档边界、误配与整批不读、已有目录保留。')
        print('=' * 78)
    finally:
        tmp.cleanup()


if __name__ == '__main__':
    main()
