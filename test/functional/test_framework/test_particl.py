#!/usr/bin/env python3
# Copyright (c) 2017-2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import re
import time
import json
import decimal
import subprocess

from .test_framework import BitcoinTestFramework
from .util import assert_equal, coverage
from .address import byte_to_base58
from .authproxy import JSONRPCException


def isclose(a, b, rel_tol=1e-09, abs_tol=0.0):
    a = decimal.Decimal(a)
    b = decimal.Decimal(b)
    return abs(a-b) <= max(decimal.Decimal(rel_tol) * decimal.Decimal(max(abs(a), abs(b))), abs_tol)


def getIndexAtProperty(arr, name, value):
    for i, o in enumerate(arr):
        try:
            if o[name] == value:
                return i
        except Exception:
            continue
    return -1


class ParticlTestFramework(BitcoinTestFramework):
    particl_mode = True
    def start_node(self, i, *args, **kwargs):
        kwargs['btcmode'] = False
        return super().start_node(i, *args, **kwargs)

    def particl_wallet(self, node, *args):
        binary = self.config["environment"]["BUILDDIR"] + '/src/particl-wallet' + self.config["environment"]["EXEEXT"]
        args = ['-datadir={}'.format(node.datadir_path), '-regtest', '-legacy'] + list(args)
        p = subprocess.Popen([binary] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        stdout, stderr = p.communicate()
        assert_equal(stderr, '')
        return p.poll()

    def tx(self, args):
        binary = 'particl-tx'
        p_args = [binary, '-regtest'] + args

        self.log.debug("Running bitcoin-tx command: %s" % ' '.join(args))
        process = subprocess.Popen(p_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        cli_stdout, cli_stderr = process.communicate()
        returncode = process.poll()
        if returncode:
            match = re.match(r'error code: ([-0-9]+)\nerror message:\n(.*)', cli_stderr)
            if match:
                code, message = match.groups()
                raise JSONRPCException(dict(code=int(code), message=message))
            # Ignore cli_stdout, raise with cli_stderr
            raise subprocess.CalledProcessError(returncode, self.binary, output=cli_stderr)
        try:
            return json.loads(cli_stdout, parse_float=decimal.Decimal)
        except json.JSONDecodeError:
            return cli_stdout.rstrip("\n")

    def start_nodes(self, extra_args=None, *args, **kwargs):
        """Start multiple particlds"""
        kwargs['btcmode'] = False
        if extra_args is None:
            if hasattr(self, "extra_args"):
                extra_args = self.extra_args
            else:
                extra_args = [None] * self.num_nodes
        assert_equal(len(extra_args), self.num_nodes)
        try:
            for i, node in enumerate(self.nodes):
                if self.is_wallet_compiled() and '-disablewallet' not in extra_args[i] and '-nowallet' not in extra_args[i] \
                   and len([a for a in extra_args[i] if a is not None and a.startswith('-wallet')]) == 0:
                    ea = ['-wallet=default_wallet',]
                    if extra_args[i] is not None:
                        ea += extra_args[i]
                else:
                    ea = extra_args[i]

                # Create all specified wallets
                for a in ea:
                    if a.startswith('-wallet'):
                        self.particl_wallet(node, a, 'create')

                node.start(ea, *args, **kwargs)
            for node in self.nodes:
                node.wait_for_rpc_connection()
        except Exception:
            # If one node failed to start, stop the others
            self.stop_nodes()
            raise

        if self.options.coveragedir is not None:
            for node in self.nodes:
                coverage.write_all_rpc_commands(self.options.coveragedir, node.rpc)

    def wait_for_height(self, node, nHeight, nTries=500):
        for i in range(nTries):
            time.sleep(1)
            ro = node.getblockchaininfo()
            if ro['blocks'] >= nHeight:
                return True
        return False

    def wait_for_mempool(self, node, txid, nTries=50):
        for i in range(50):
            time.sleep(0.5)
            try:
                ro = node.getmempoolentry(txid)

                if ro['vsize'] >= 100 and ro['height'] >= 0:
                    return True
            except Exception:
                continue
        return False

    def wait_for_wtx(self, node, txid, nTries=20):
        for i in range(50):
            time.sleep(0.5)
            try:
                node.gettransaction(txid)
                return True
            except Exception:
                continue
        return False

    def waitForSmsgExchange(self, nMessages, nodeA, nodeB, count_purged=False):
        nodes = self.nodes

        fPass = False
        for i in range(30):
            time.sleep(0.5)
            ro = nodes[nodeA].smsgbuckets()
            total_messages = ro['total']['messages']
            if count_purged:
                total_messages += ro['total'].get("numpurged", 0)
            if total_messages == nMessages:
                fPass = True
                break
        assert (fPass)

        fPass = False
        for i in range(30):
            time.sleep(0.5)
            ro = nodes[nodeB].smsgbuckets()
            total_messages = ro['total']['messages']
            if count_purged:
                total_messages += ro['total'].get("numpurged", 0)
            if total_messages == nMessages:
                fPass = True
                break
        assert (fPass)

        # Messages are stored before the scan thread delivers them to the inbox
        for node in (nodes[nodeA], nodes[nodeB]):
            self.wait_until(lambda: node.smsggetinfo().get('pending_scan', 0) == 0)

    def stakeToHeight(self, height, fSync=True, nStakeNode=0, nSyncCheckNode=1):
        self.nodes[nStakeNode].walletsettings('stakelimit', {'height': height})
        self.nodes[nStakeNode].reservebalance(False)
        assert (self.wait_for_height(self.nodes[nStakeNode], height))
        self.nodes[nStakeNode].reservebalance(True, 10000000)
        if not fSync:
            return
        self.sync_all()
        assert (self.nodes[nSyncCheckNode].getblockcount() == height)

    def stakeBlocks(self, nBlocks, nStakeNode=0, fSync=True):
        height = self.nodes[nStakeNode].getblockcount()
        self.stakeToHeight(height + nBlocks, fSync=fSync, nStakeNode=nStakeNode)

    def jsonDecimal(self, obj):
        if isinstance(obj, decimal.Decimal):
            return str(obj)
        raise TypeError

    def dumpj(self, obj):
        return json.dumps(obj, indent=4, default=self.jsonDecimal)

    def set_test_params(self):
        """Tests must this method to change default values for number of nodes, topology, etc"""
        raise NotImplementedError

    def run_test(self):
        """Tests must override this method to define test logic"""
        raise NotImplementedError

    def connect_nodes_bi(self, a, b):
        self.connect_nodes(a, b)
        self.connect_nodes(b, a)

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def get_genesis_coins_a_mnemonic(self):
        return 'abandon baby cabbage dad eager fabric gadget habit ice kangaroo lab absorb'

    def import_genesis_coins_a(self, node):
        node.extkeyimportmaster(self.get_genesis_coins_a_mnemonic())
        assert (node.getwalletinfo()['total_balance'] == 100000)

    def import_genesis_coins_b(self, node):
        node.extkeyimportmaster('pact mammal barrel matrix local final lecture chunk wasp survey bid various book strong spread fall ozone daring like topple door fatigue limb olympic', '', 'true', '', '', 0, {'createextkeys': 1})
        assert (node.getwalletinfo()['total_balance'] == 25000)


def bytes_to_wif(b, compressed=True):
    if compressed:
        b += b'\x01'
    return byte_to_base58(b, 0x2e)
