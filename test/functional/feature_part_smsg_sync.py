#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Run an SMSG network for hours under churn, then report how messages spread.

Each node connects to two random others. Links drop and reconnect, the network splits and rejoins,
nodes restart, locked wallets receive and unlock later, a Python peer answers slowly, wrongly or not
at all. Nothing is asserted: the run is recorded and reported.
Run on request: test_runner.py --particllong --withstdout, or directly with --hours, --nodes, --rate.
"""

import json
import os
import random
import statistics
import struct
import time

from collections import Counter
from io import BytesIO

from test_framework.messages import deser_string
from test_framework.p2p import p2p_lock
from test_framework.test_particl import ParticlTestFramework

import p2p_part_smsg as _smsg

WALLET_PASSPHRASE = 'smsgsync'
DAY = 600  # Regtest, -smsgsregtestadjust
RETENTION = 31 * DAY
DEBUG_EXCLUDE = ['net', 'bench', 'validation', 'mempool', 'estimatefee', 'coindb', 'rpc', 'http', 'pos', 'hdwallet']
LOG_PATTERNS = [
    'POTENTIAL DEADLOCK', 'Assertion', 'ERROR', 'exceeded rate limit', 'SmsgMisbehaving', 'Node is ignoring peer',
    'This node will ignore peer', 'timed out', 'no penalty for the lock', 'kept listing', 'storing message to scan later',
]


class BadPeer(_smsg.SmsgPeer):
    """Lists messages it holds, then answers a smsgWant at once, late, never, or with junk"""
    def __init__(self, raws_by_bucket):
        super().__init__()
        self.mode = 'honest'
        self.raws_by_bucket = raws_by_bucket
        self.pending = []
        self.num_wants = 0

    def store(self, message):
        pass

    def on_smsgShow(self, message):
        payload = deser_string(BytesIO(message.data))
        for bucket in _smsg.shown_buckets(payload):
            raws = self.raws_by_bucket.get(bucket)
            if not raws:
                continue
            if self.mode == 'junk':
                self.send_smsg('smsgHave', struct.pack('<q', bucket) + os.urandom(16 * 3))
            else:
                self.send_smsg('smsgHave', _smsg.have_data(bucket, raws))

    def on_smsgWant(self, message):
        payload = deser_string(BytesIO(message.data))
        bucket = struct.unpack('<q', payload[:8])[0]
        wanted = _smsg.wanted_tokens(payload)
        raws = [r for r in self.raws_by_bucket.get(bucket, []) if _smsg.msg_token(r) in wanted]
        self.num_wants += 1
        if not raws or self.mode == 'silent':
            return
        if self.mode == 'slow':
            self.pending.append((time.time() + random.uniform(20, 100), bucket, raws))
            return
        self.send_smsg('smsgMsg', _smsg.batch_data(bucket, raws))


class SmsgSyncStressTest(ParticlTestFramework):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument('--nodes', type=int, default=12, help='Nodes (default: %(default)s)')
        parser.add_argument('--hours', type=float, default=6, help='Hours of traffic and churn (default: %(default)s)')
        parser.add_argument('--rate', type=float, default=24, help='Messages a minute (default: %(default)s)')
        parser.add_argument('--paidpercent', type=float, default=5, help='Percent of the messages from the funded nodes that are paid (default: %(default)s)')
        parser.add_argument('--lockednodes', type=int, default=2, help='Nodes with a locked wallet (default: %(default)s)')
        parser.add_argument('--oldnodes', type=int, default=2, help='Nodes run with --oldparticld or --oldversion (default: %(default)s)')
        parser.add_argument('--oldparticld', default='', help='Path to an older particld for the old nodes')
        parser.add_argument('--oldversion', type=int, default=0, help='Version of the older particld, as 27020600, for its startup arguments and --previous-releases')
        parser.add_argument('--linkinterval', type=float, default=60, help='Seconds between dropping a link and making another (default: %(default)s)')
        parser.add_argument('--partitioninterval', type=float, default=1800, help='Seconds between splits (default: %(default)s)')
        parser.add_argument('--partitionlength', type=float, default=600, help='Seconds a split lasts (default: %(default)s)')
        parser.add_argument('--restartinterval', type=float, default=1200, help='Seconds between node restarts (default: %(default)s)')
        parser.add_argument('--unlockinterval', type=float, default=900, help='Seconds between unlocking the locked wallets (default: %(default)s)')
        parser.add_argument('--unlockseconds', type=int, default=60, help='Seconds the locked wallets stay unlocked (default: %(default)s)')
        parser.add_argument('--peerinterval', type=float, default=30, help='Seconds between bad peer actions (default: %(default)s)')
        parser.add_argument('--stakeinterval', type=float, default=300, help='Seconds between blocks staked while paid messages wait (default: %(default)s)')
        parser.add_argument('--sampleinterval', type=float, default=60, help='Seconds between samples (default: %(default)s)')
        parser.add_argument('--quietseconds', type=float, default=1200, help='Seconds allowed to converge after the traffic stops (default: %(default)s)')

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = self.options.nodes
        args = ['-wallet=default_wallet', '-smsgsaddnewkeys', '-reservebalance=10000000'] + ['-debugexclude=' + c for c in DEBUG_EXCLUDE]
        self.extra_args = [list(args) for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        n = self.num_nodes
        self.old_nodes = set()
        versions = [None] * n
        binary = None
        if self.options.oldparticld or self.options.oldversion:
            self.old_nodes = set(range(n - self.options.oldnodes, n))
            for i in self.old_nodes:
                versions[i] = self.options.oldversion or None
            if self.options.oldparticld:
                binary = [self.options.oldparticld if i in self.old_nodes else self.options.bitcoind for i in range(n)]
        self.add_nodes(n, extra_args=self.extra_args, binary=binary, versions=versions)
        self.start_nodes()

    def running(self):
        return [i for i in range(self.num_nodes) if self.nodes[i].running]

    def allowed(self, a, b):
        return self.group is None or self.group[a] == self.group[b]

    def connect(self, a, b):
        try:
            self.connect_nodes(a, b)
            self.links.add(frozenset((a, b)))
            return True
        except Exception as e:
            self.note_error('connect %d %d' % (a, b), e)
            return False

    def disconnect(self, a, b, keep=False):
        try:
            self.disconnect_nodes(a, b)
        except Exception as e:
            self.note_error('disconnect %d %d' % (a, b), e)
        if not keep:
            self.links.discard(frozenset((a, b)))

    def relink(self, i):
        for link in list(self.links):
            if i not in link:
                continue
            j = next(iter(link - {i}))
            if self.allowed(i, j) and self.nodes[j].running:
                self.connect(i, j)

    def note_error(self, what, e):
        self.events['error'] += 1
        self.errors.append({'t': round(time.time() - self.t_start), 'what': what, 'error': str(e)[:300]})
        self.log.warning('%s: %s' % (what, str(e)[:300]))

    def check_crashes(self):
        for i in range(self.num_nodes):
            node = self.nodes[i]
            if not node.running or node.process is None or node.process.poll() is None:
                continue
            stderr = ''
            try:
                node.stderr.seek(0)
                stderr = node.stderr.read().decode('utf8', errors='replace')[-2000:]
            except Exception:
                pass
            self.crashes.append({'t': round(time.time() - self.t_start), 'node': i, 'code': node.process.returncode, 'stderr': stderr})
            self.log.warning('Node %d exited with code %d, restarting it' % (i, node.process.returncode))
            node.running = False
            node.process = None
            node.rpc_connected = False
            node.rpc = None
            node.p2ps = []
            try:
                self.start_node(i)
                self.relink(i)
            except Exception as e:
                self.note_error('restart crashed node %d' % i, e)

    def send_message(self):
        senders = [i for i in self.running() if i not in self.locked_nodes]
        if len(senders) < 1:
            return
        sender = random.choice(senders)
        recipient = random.choice([j for j in range(self.num_nodes) if j != sender])
        paid = sender in self.paid_senders and random.uniform(0, 100) < self.options.paidpercent
        text = 'm%d %s' % (len(self.messages), os.urandom(random.randint(8, 600)).hex())
        days = random.randint(1, 31)
        try:
            ro = self.nodes[sender].smsgsend(self.addresses[sender], self.addresses[recipient], text, paid, days)
        except Exception as e:
            self.events['send_failed'] += 1
            self.note_error('smsgsend %d -> %d' % (sender, recipient), e)
            return
        self.messages.append({'msgid': ro['msgid'], 'from': sender, 'to': recipient, 'paid': paid, 'ttl': days * DAY, 'sent': time.time(), 'delivered': None, 'exported': False})
        if paid:
            self.paid_waiting = True

    def churn_link(self):
        if self.links:
            a, b = tuple(random.choice(list(self.links)))
            self.disconnect(a, b)
        live = self.running()
        pairs = [(a, b) for a in live for b in live if a < b and frozenset((a, b)) not in self.links and self.allowed(a, b)]
        if pairs:
            self.connect(*random.choice(pairs))
        self.events['link_churn'] += 1

    def start_partition(self):
        order = list(range(self.num_nodes))
        random.shuffle(order)
        cut = random.randint(2, self.num_nodes - 2)
        self.group = {i: (0 if k < cut else 1) for k, i in enumerate(order)}
        self.cut_links = [link for link in self.links if len({self.group[i] for i in link}) > 1]
        for link in self.cut_links:
            self.disconnect(*tuple(link), keep=True)
        self.events['partition'] += 1
        self.log.info('Split %s | %s, %d links cut' % (sorted(order[:cut]), sorted(order[cut:]), len(self.cut_links)))

    def end_partition(self):
        self.group = None
        for link in self.cut_links:
            a, b = tuple(link)
            if self.nodes[a].running and self.nodes[b].running:
                self.connect(a, b)
        self.cut_links = []
        self.log.info('Split rejoined')

    def restart_random(self):
        live = self.running()
        if not live:
            return
        i = random.choice(live)
        try:
            self.restart_node(i)
        except Exception as e:
            self.note_error('restart node %d' % i, e)
            return
        self.relink(i)
        self.events['restart'] += 1

    def unlock_wallets(self, seconds=None):
        for i in self.locked_nodes:
            if not self.nodes[i].running:
                continue
            try:
                self.nodes[i].walletpassphrase(WALLET_PASSPHRASE, seconds or self.options.unlockseconds)
            except Exception as e:
                self.note_error('unlock node %d' % i, e)
        self.events['unlock'] += 1

    def stake_if_paid(self):
        node = self.nodes[0]
        if not node.running:
            return
        try:
            height = node.getblockcount()
            if self.stake_target is not None and height >= self.stake_target:
                node.reservebalance(True, 10000000)
                self.stake_target = None
                self.events['block'] += 1
            if self.stake_target is None:
                if not self.paid_waiting:
                    return
                self.stake_target = height + 1
                self.paid_waiting = False
            node.walletsettings('stakelimit', {'height': self.stake_target})
            node.reservebalance(False)
        except Exception as e:
            self.note_error('stake', e)

    def collect_raws(self):
        now = time.time()
        with p2p_lock:
            for bucket in [b for b in self.raws_by_bucket if b < now - RETENTION]:
                del self.raws_by_bucket[bucket]
        for m in [m for m in self.messages if m['delivered'] and not m['exported']][:5]:
            m['exported'] = True
            try:
                raw = bytes.fromhex(self.nodes[m['to']].smsg(m['msgid'], {'export': True})['raw'])
            except Exception:
                continue
            bucket = _smsg.msg_time(raw) - _smsg.msg_time(raw) % _smsg.BUCKET_LEN
            with p2p_lock:
                raws = self.raws_by_bucket.setdefault(bucket, [])
                if len(raws) < 20:
                    raws.append(raw)

    def peer_action(self):
        peer_ok = self.peer is not None and self.peer.is_connected and self.nodes[self.peer_node].running
        if not peer_ok or random.random() < 0.2:
            if peer_ok:
                self.nodes[self.peer_node].disconnect_p2ps()
            live = self.running()
            if not live:
                return
            self.peer_node = random.choice(live)
            try:
                self.peer = self.nodes[self.peer_node].add_p2p_connection(BadPeer(self.raws_by_bucket))
            except Exception as e:
                self.peer = None
                self.note_error('bad peer attach %d' % self.peer_node, e)
                return
            self.events['peer_attach'] += 1
        self.peer.mode = random.choice(['honest', 'slow', 'silent', 'junk'])
        self.events['peer_' + self.peer.mode] += 1
        with p2p_lock:
            buckets = list(self.raws_by_bucket)
        try:
            if self.peer.mode == 'junk' and random.random() < 0.5:
                bucket = random.choice(buckets) if buckets else int(time.time()) // _smsg.BUCKET_LEN * _smsg.BUCKET_LEN
                raws = self.raws_by_bucket.get(bucket, [])
                if raws and random.random() < 0.5:
                    self.peer.send_smsg('smsgMsg', _smsg.batch_data(bucket, raws[:1]))
                else:
                    self.peer.send_smsg('smsgInv', struct.pack('<I', 100000) + os.urandom(16))
            elif buckets:
                bucket = random.choice(buckets)
                self.peer.send_smsg('smsgInv', _smsg.inv_data(bucket, len(self.raws_by_bucket[bucket]) + random.randint(0, 5)))
        except Exception as e:
            self.note_error('bad peer send', e)

    def deliver_peer_pending(self):
        if self.peer is None:
            return
        now = time.time()
        with p2p_lock:
            due = [p for p in self.peer.pending if p[0] <= now]
            self.peer.pending = [p for p in self.peer.pending if p[0] > now]
        for _, bucket, raws in due:
            try:
                self.peer.send_smsg('smsgMsg', _smsg.batch_data(bucket, raws))
            except Exception:
                pass

    def check_delivered(self):
        now = time.time()
        for m in self.messages:
            if m['delivered'] or not self.nodes[m['to']].running:
                continue
            try:
                if self.nodes[m['to']].smsg(m['msgid'])['location'] == 'inbox':
                    m['delivered'] = now
            except Exception:
                pass

    def components(self):
        live = set(self.running())
        seen, result = set(), []
        for start in live:
            if start in seen:
                continue
            comp, todo = [], [start]
            seen.add(start)
            while todo:
                i = todo.pop()
                comp.append(i)
                for link in self.links:
                    if i in link:
                        j = next(iter(link - {i}))
                        if j in live and j not in seen and self.allowed(i, j):
                            seen.add(j)
                            todo.append(j)
            result.append(sorted(comp))
        return result

    def sample(self):
        now = time.time()
        self.check_delivered()
        self.collect_raws()
        record = {'t': round(now - self.t_start), 'nodes': {}, 'components': []}
        bucket_sets = {}
        for i in self.running():
            node = self.nodes[i]
            try:
                stats = node.smsgbuckets('stats')
                peers = node.smsgpeers()
            except Exception as e:
                record['nodes'][i] = {'error': str(e)[:200]}
                continue
            bucket_sets[i] = json.dumps(sorted((str(b.get('bucket')), str(b.get('hash'))) for b in stats.get('buckets', [])))
            misbehaving = max([p.get('misbehaving', 0) for p in peers] or [0])
            ignored = sum(1 for p in peers if p.get('ignoreuntil', 0) > now)
            rss = None
            try:
                with open('/proc/%d/status' % node.process.pid, encoding='utf8') as f:
                    rss = next((int(line.split()[1]) for line in f if line.startswith('VmRSS:')), None)
            except Exception:
                pass
            record['nodes'][i] = {
                'messages': stats.get('total', {}).get('messages'), 'buckets': stats.get('total', {}).get('numbuckets'),
                'peers': len(peers), 'misbehaving': misbehaving, 'ignored': ignored,
                'numwantsent': sum(p.get('numwantsent', 0) for p in peers),
                'receivecounter': max([p.get('receivecounter', 0) for p in peers] or [0]),
                'ignoredcounter': sum(p.get('ignoredcounter', 0) for p in peers), 'rss_kb': rss,
            }
            summary = self.node_summary[i]
            summary['max_misbehaving'] = max(summary['max_misbehaving'], misbehaving)
            summary['ignored_samples'] += 1 if ignored else 0
            summary['max_rss_kb'] = max(summary['max_rss_kb'], rss or 0)
        agree_all = True
        for comp in self.components():
            distinct = len({bucket_sets[i] for i in comp if i in bucket_sets})
            record['components'].append({'nodes': comp, 'bucket_sets': distinct})
            agree_all = agree_all and distinct <= 1
        record['sent'] = len(self.messages)
        record['delivered'] = sum(1 for m in self.messages if m['delivered'])
        with open(self.samples_path, 'a', encoding='utf8') as f:
            f.write(json.dumps(record) + '\n')
        self.log.info('t=%ds sent %d delivered %d pending %d, %d components, bucket sets agree: %s' % (
            record['t'], record['sent'], record['delivered'], record['sent'] - record['delivered'], len(record['components']), agree_all))
        return agree_all

    def log_counts(self, i):
        counts = Counter()
        try:
            with open(self.nodes[i].debug_log_path, encoding='utf8', errors='replace') as f:
                for line in f:
                    for pattern in LOG_PATTERNS:
                        if pattern in line:
                            counts[pattern] += 1
        except Exception as e:
            counts['unreadable: ' + str(e)[:100]] += 1
        return dict(counts)

    def latency_stats(self, values):
        if not values:
            return {}
        values = sorted(values)
        return {'count': len(values), 'min': round(values[0], 1), 'median': round(statistics.median(values), 1),
                'p95': round(values[min(len(values) - 1, int(len(values) * 0.95))], 1), 'max': round(values[-1], 1)}

    def run_test(self):
        nodes = self.nodes
        n = self.num_nodes
        self.t_start = time.time()
        self.events = Counter()
        self.errors, self.crashes, self.messages = [], [], []
        self.links, self.cut_links, self.group = set(), [], None
        self.raws_by_bucket = {}
        self.peer, self.peer_node = None, None
        self.paid_waiting = False
        self.stake_target = None
        self.samples_path = os.path.join(self.options.tmpdir, 'smsg_sync_samples.jsonl')
        self.node_summary = {i: {'max_misbehaving': 0, 'ignored_samples': 0, 'max_rss_kb': 0} for i in range(n)}
        params = {k: getattr(self.options, k) for k in ('nodes', 'hours', 'rate', 'paidpercent', 'lockednodes', 'oldnodes', 'oldparticld', 'oldversion',
                  'linkinterval', 'partitioninterval', 'partitionlength', 'restartinterval', 'unlockinterval', 'unlockseconds', 'peerinterval',
                  'stakeinterval', 'sampleinterval', 'quietseconds')}
        self.log.info('Parameters: %s' % json.dumps(params))

        self.log.info('Setting up wallets and SMSG addresses')
        self.import_genesis_coins_a(nodes[0])
        self.import_genesis_coins_b(nodes[1])
        for i in range(2, n):
            nodes[i].extkeyimportmaster(nodes[i].mnemonic('new')['master'])
        self.addresses, pubkeys = [], []
        for i in range(n):
            address = nodes[i].getnewaddress()
            keys = nodes[i].smsglocalkeys()['wallet_keys']
            pubkeys.append(next(k['public_key'] for k in keys if k['address'] == address))
            self.addresses.append(address)
        for i in range(n):
            for j in range(n):
                if i != j:
                    nodes[i].smsgaddaddress(self.addresses[j], pubkeys[j])
        candidates = [i for i in range(2, n) if i not in self.old_nodes]
        self.locked_nodes = set(random.sample(candidates, min(self.options.lockednodes, len(candidates))))
        for i in self.locked_nodes:
            nodes[i].encryptwallet(WALLET_PASSPHRASE)
        self.paid_senders = {0, 1}
        self.log.info('Locked wallets on %s, old version nodes %s' % (sorted(self.locked_nodes), sorted(self.old_nodes)))

        for i in range(n):
            for j in random.sample([k for k in range(n) if k != i], 2):
                if frozenset((i, j)) not in self.links:
                    self.connect(i, j)

        now = time.time()
        t_end = now + self.options.hours * 3600
        due = {
            'send': now, 'link': now + self.options.linkinterval, 'partition': now + self.options.partitioninterval,
            'restart': now + self.options.restartinterval, 'unlock': now + self.options.unlockinterval,
            'peer': now, 'stake': now + self.options.stakeinterval, 'sample': now + self.options.sampleinterval,
        }
        self.log.info('Running for %.2f hours' % self.options.hours)
        while time.time() < t_end:
            now = time.time()
            self.check_crashes()
            self.deliver_peer_pending()
            if now >= due['send']:
                self.send_message()
                due['send'] = now + random.expovariate(self.options.rate / 60)
            if now >= due['link']:
                self.churn_link()
                due['link'] = now + self.options.linkinterval
            if now >= due['partition']:
                if self.group is None:
                    self.start_partition()
                    due['partition'] = now + self.options.partitionlength
                else:
                    self.end_partition()
                    due['partition'] = now + self.options.partitioninterval
            if now >= due['restart']:
                self.restart_random()
                due['restart'] = now + self.options.restartinterval
            if now >= due['unlock']:
                self.unlock_wallets()
                due['unlock'] = now + self.options.unlockinterval
            if now >= due['peer']:
                self.peer_action()
                due['peer'] = now + self.options.peerinterval
            if now >= due['stake']:
                self.stake_if_paid()
                due['stake'] = now + self.options.stakeinterval
            if now >= due['sample']:
                self.sample()
                due['sample'] = now + self.options.sampleinterval
            time.sleep(min(1.0, max(0.05, min(due.values()) - time.time())))

        self.log.info('Traffic stopped, rejoining the network and waiting to converge')
        if self.group is not None:
            self.end_partition()
        if self.peer is not None and self.nodes[self.peer_node].running:
            self.nodes[self.peer_node].disconnect_p2ps()
        self.check_crashes()
        for i in range(n):
            j = (i + 1) % n
            if frozenset((i, j)) not in self.links and nodes[i].running and nodes[j].running:
                self.connect(i, j)
        self.unlock_wallets(int(self.options.quietseconds) + 60)
        self.stake_if_paid()
        quiet_start = time.time()
        converged = False
        while time.time() < quiet_start + self.options.quietseconds:
            time.sleep(30)
            self.check_crashes()
            self.stake_if_paid()
            agree = self.sample()
            if agree and len(self.components()) == 1 and all(m['delivered'] for m in self.messages):
                converged = True
                break

        latencies = [m['delivered'] - m['sent'] for m in self.messages if m['delivered']]
        latencies_locked = [m['delivered'] - m['sent'] for m in self.messages if m['delivered'] and m['to'] in self.locked_nodes]
        now = time.time()
        undelivered = [{k: m[k] for k in ('msgid', 'from', 'to', 'paid', 'ttl')} | {'sent': round(m['sent'] - self.t_start), 'expired': now > m['sent'] + m['ttl']}
                       for m in self.messages if not m['delivered']]
        undelivered_live = [m for m in undelivered if not m['expired']]
        report = {
            'parameters': params,
            'seconds': round(time.time() - self.t_start),
            'events': dict(self.events),
            'crashes': self.crashes,
            'errors': self.errors[:200],
            'messages': {'sent': len(self.messages), 'paid': sum(1 for m in self.messages if m['paid']),
                         'delivered': len(latencies), 'undelivered_expired': len(undelivered) - len(undelivered_live),
                         'undelivered_live': len(undelivered_live), 'undelivered_live_first': undelivered_live[:50]},
            'latency_resolution_seconds': self.options.sampleinterval,
            'latency': self.latency_stats(latencies),
            'latency_to_locked_wallets': self.latency_stats(latencies_locked),
            'end': {'converged': converged, 'seconds': round(time.time() - quiet_start), 'components': self.components()},
            'nodes': {i: dict(self.node_summary[i], old=i in self.old_nodes, locked=i in self.locked_nodes, log=self.log_counts(i)) for i in range(n)},
            'bad_peer_wants': self.peer.num_wants if self.peer is not None else 0,
        }
        report_path = os.path.join(self.options.tmpdir, 'smsg_sync_report.json')
        with open(report_path, 'w', encoding='utf8') as f:
            json.dump(report, f, indent=2)
        self.log.info('Report: %s' % report_path)
        self.log.info('Samples: %s' % self.samples_path)
        self.log.info(json.dumps({k: report[k] for k in ('seconds', 'events', 'messages', 'latency', 'latency_to_locked_wallets', 'end')}, indent=2))
        self.log.info('Crashes: %d, errors: %d' % (len(self.crashes), len(self.errors)))


if __name__ == '__main__':
    SmsgSyncStressTest().main()
