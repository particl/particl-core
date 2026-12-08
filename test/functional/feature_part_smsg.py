#!/usr/bin/env python3
# Copyright (c) 2017-2025 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import hmac
import json
import struct
import time

from test_framework.test_particl import ParticlTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_raises_rpc_error


def is_hex(s):
    if not s:
        return False
    allowed = set('0123456789abcdefABCDEF')
    return all(c in allowed for c in s)


class SmsgTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True  # Don't copy from cache
        self.num_nodes = 3
        self.extra_args = [ ['-smsgscanincoming','-smsgsaddnewkeys'] for i in range(self.num_nodes) ]
        self.extra_args[2].append('-nosmsg')

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes_bi(0, 1)
        self.connect_nodes_bi(0, 2)

    def run_test(self):
        nodes = self.nodes

        nodes[0].extkeyimportmaster(nodes[0].mnemonic('new')['master'])
        self.import_genesis_coins_a(nodes[1])

        address0 = nodes[0].getnewaddress()  # Will be different each run
        address1 = nodes[1].getnewaddress()
        assert (address1 == 'pX9N6S76ZtA5BfsiJmqBbjaEgLMHpt58it')

        assert ('SMSG' in self.dumpj(nodes[1].getnetworkinfo()['localservicesnames']))

        ro = nodes[0].smsglocalkeys()
        assert (len(ro['wallet_keys']) == 1)

        address0_pk = ro['wallet_keys'][0]['public_key']
        ro = nodes[1].smsgaddaddress(address0, address0_pk)
        assert (ro['result'] == 'Public key added to db.')

        ro = nodes[1].smsgbuckets()
        assert (ro['total']['numbuckets'] == 0)

        ro = nodes[1].smsgsend(address1, address0, "Test 1->0.")
        assert (ro['result'] == 'Sent.')

        self.waitForSmsgExchange(1, 1, 0)

        ro = nodes[1].smsgbuckets()
        assert (ro['total']['numbuckets'] == 1)
        ro = nodes[0].smsgbuckets()
        assert (ro['total']['numbuckets'] == 1)

        ro = nodes[0].smsginbox()
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['from'] == address1)
        assert (ro['messages'][0]['text'] == 'Test 1->0.')

        # - node0 should have got pubkey for address1 by receiving msg from address1

        ro = nodes[0].smsgsend(address0, address1, "Reply 0->1.")
        assert (ro['result'] == 'Sent.')

        self.waitForSmsgExchange(2, 0, 1)

        ro = nodes[1].smsginbox()
        assert (ro['messages'][0]['to'] == address1)
        assert (ro['messages'][0]['text'] == 'Reply 0->1.')
        smsgview_msges = nodes[1].smsgview()['messages']
        assert (len(smsgview_msges) == 2)
        assert ("text" in smsgview_msges[0])
        smsgview_msges = nodes[1].smsgview("*", "asc", "", "", {"encoding": "hex"})["messages"]
        assert (len(smsgview_msges) == 2)
        assert ("hex" in smsgview_msges[0])
        assert (len(nodes[1].smsgoutbox()['messages']) == 1)

        nodes[1].smsgdisable()

        try:
            nodes[1].smsgsend(address1, address0, "Test 1->0. 2")
            assert (False), "smsgsend while disabled."
        except JSONRPCException as e:
            assert ("Secure messaging is disabled." in e.error['message'])

        ro = nodes[1].smsgenable()
        sendoptions = {'returnmsg': True}
        ro = nodes[1].smsgsend(address1, address0, "Test 1->0. 2", False, 1, False, sendoptions)
        assert (ro['result'] == 'Sent.')
        assert (is_hex(ro['msg']) and len(ro['msg']) == 440)

        self.waitForSmsgExchange(3, 1, 0)

        ro = nodes[0].smsginbox('count')
        assert (ro['num_messages'] == 2)
        ro = nodes[0].smsginbox('count', '', {'unread_only': True})
        assert (ro['num_messages'] == 1)

        ro = nodes[0].smsginbox()
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['from'] == address1)
        assert (ro['messages'][0]['text'] == 'Test 1->0. 2')

        self.log.info('Testing smsgin/outbox pagination')
        ro = nodes[0].smsginbox('all')
        assert (len(ro['messages']) == 2)
        msgids = [ro['messages'][0]['msgid'], ro['messages'][1]['msgid']]
        ro = nodes[0].smsginbox('all', '', {'max_results': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['msgid'] == msgids[0])
        ro = nodes[0].smsginbox('all', '', {'max_results': 1, 'offset': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['msgid'] == msgids[1])

        self.log.info('Testing smsgin/outbox num_messages')
        ro = nodes[0].smsginbox('all', '', {'max_results': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['num_messages'] == 2)
        ro = nodes[0].smsginbox('all', '', {'max_results': 1, 'offset': 5})
        assert (len(ro['messages']) == 0)
        assert (ro['num_messages'] == 2)
        ro = nodes[0].smsginbox('all', '. 2', {'max_results': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['text'] == 'Test 1->0. 2')
        assert (ro['num_messages'] == 1)
        ro = nodes[0].smsginbox('all', '. 2', {'max_results': 1, 'offset': 1})
        assert (len(ro['messages']) == 0)
        assert (ro['num_messages'] == 1)
        assert (nodes[0].smsginbox('unread')['num_messages'] == 0)

        ro = nodes[1].smsgoutbox('all')
        assert (len(ro['messages']) == 2)
        msgids = [ro['messages'][0]['msgid'], ro['messages'][1]['msgid']]
        ro = nodes[1].smsgoutbox('all', '', {'max_results': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['msgid'] == msgids[0])
        assert (ro['num_messages'] == 2)
        ro = nodes[1].smsgoutbox('all', '', {'max_results': 1, 'offset': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['msgid'] == msgids[1])
        assert (ro['num_messages'] == 2)
        ro = nodes[1].smsgoutbox('all', '. 2', {'max_results': 1})
        assert (len(ro['messages']) == 1)
        assert (ro['num_messages'] == 1)
        assert (nodes[1].smsgoutbox('count')['num_messages'] == 2)

        msg = 'Test anon 1->0. 2'
        ro = nodes[1].smsgsendanon(address0, msg)
        assert (ro['result'] == 'Sent.')
        assert (len(ro['msgid']) == 56)

        i = 0
        for i in range(20):
            ro = nodes[0].smsginbox()
            if len(ro['messages']) >= 1:
                break
            time.sleep(1)
        assert (i < 20)
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['from'] == 'anon')
        assert (ro['messages'][0]['text'] == msg)

        ro = nodes[0].smsgscanchain()
        assert ('Completed' in ro['result'])

        self.log.info('Test smsgsend without submitmsg')
        sendoptions = {'submitmsg': False}
        ro = nodes[1].smsgsend(address1, address0, 'Test 1->0 no network', False, 1, False, sendoptions)
        assert ('Not Sent' in ro['result'])
        msg0_from1 = ro['msg']
        msg0_id = ro['msgid']
        assert (len(nodes[1].smsgoutbox()['messages']) == 4)

        assert (len(nodes[0].smsginbox()['messages']) == 0)
        assert (nodes[0].smsgimport(msg0_from1)['msgid'] == msg0_id)
        ro = nodes[0].smsginbox()
        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['text'] == 'Test 1->0 no network')
        assert (ro['messages'][0]["payloadversion"] == 1)

        sendoptions = {'submitmsg': False, 'savemsg': False}
        ro = nodes[1].smsgsend(address1, address0, 'Test 1->0 no network, no outbox', False, 1, False, sendoptions)
        assert (len(nodes[1].smsgoutbox()['messages']) == 4)  # No change

        self.log.info('Test nosmsg')
        assert ('SMSG' not in self.dumpj(nodes[2].getnetworkinfo()['localservicesnames']))

        self.log.info('Test smsgdebug')
        nodes[0].smsgdebug('clearbanned')

        self.log.info('Test smsgpeers')
        assert (len(nodes[0].smsgpeers()) == 2)

        self.log.info('Test payload version 2')
        msg = 'Test plaintext version 2' * 5
        sendoptions = {'submitmsg': False, 'savemsg': False, 'payload_format_version': 2, 'compression': 0}
        ro = nodes[1].smsgsend(address1, address0, msg, False, 1, False, sendoptions)

        assert (len(ro['msg']) == 664)
        assert ('Not Sent' in ro['result'])

        sendoptions = {'submitmsg': False, 'savemsg': False, 'payload_format_version': 2, 'compression': 1}
        ro = nodes[1].smsgsend(address1, address0, msg, False, 1, False, sendoptions)
        assert (len(ro['msg']) == 472)
        assert ('Not Sent' in ro['result'])
        assert (nodes[0].smsgimport(ro['msg'])['msgid'] == ro['msgid'])
        assert (nodes[0].smsg(ro['msgid'])['text'] == msg)

        msg_long = msg * 2  # Over 128 bytes, so compression 2 and payload format 1 compress it
        for sendoptions in ({'submitmsg': False, 'savemsg': False, 'payload_format_version': 2, 'compression': 2},
                            {'submitmsg': False, 'savemsg': False}):
            ro = nodes[1].smsgsend(address1, address0, msg_long, False, 1, False, sendoptions)
            assert (nodes[0].smsgimport(ro['msg'])['msgid'] == ro['msgid'])
            assert (nodes[0].smsg(ro['msgid'])['text'] == msg_long)

        self.log.info("Test remote address management")
        addresses_1 = nodes[1].smsgaddresses()
        assert (len(addresses_1) == 2)
        assert (address0 in addresses_1)
        addresses_1_2 = nodes[1].smsgaddresses(1, 1)
        assert (len(addresses_1_2) == 1)
        assert (addresses_1_2[0] == addresses_1[1])

        nodes[1].smsgremoveaddress(address0)
        addresses_1 = nodes[1].smsgaddresses()
        assert (len(addresses_1) == 1)

        vk0 = nodes[0].dumpprivkey(address0)

        nodes[1].smsgimportprivkey(vk0, "smsg test address")
        localkeys_1 = nodes[1].smsglocalkeys()
        assert (len(localkeys_1["smsg_keys"]) == 1)
        nodes[1].smsgremoveprivkey(address0)
        localkeys_1 = nodes[1].smsglocalkeys()
        assert (len(localkeys_1["smsg_keys"]) == 0)

        ro = nodes[1].smsgoptions("set", "addReceivedPubkeys", False)
        assert ("addReceivedPubkeys = false" in json.dumps(ro))

        msg: str = "Test 0->1, no pk."
        sendoptions = {"submitmsg": False, "payload_format_version": 2, "compression": 0}
        ro = nodes[0].smsgsend(address0, address1, msg, False, 1, False, sendoptions)
        assert (ro["result"] == "Not Sent.")
        smsg_id = ro["msgid"]
        smsg_hex = ro["msg"]
        options = {"submitmsg": True, "rehashmsg": False}
        ro = nodes[1].smsgimport(smsg_hex, options)
        assert (ro["msgid"] == smsg_id)
        options = {"pubkey_from": True}
        ro = nodes[1].smsginbox("unread", "", options)
        assert (ro["messages"][0]["from"] == address0)
        assert (len(ro["messages"][0]["pubkey_from"]) == 66)
        assert (ro["messages"][0]["text"] == msg)
        assert (ro["messages"][0]["payloadversion"] == 2)
        ro = nodes[1].smsg(smsg_id, options)
        assert (len(ro["pubkey_from"]) == 66)

        msg: str = "Test 0->1, decodehex."
        msg_hex = msg.encode("utf-8").hex()
        sendoptions = {"submitmsg": False, "decodehex": True, "savemsg": False, "payload_format_version": 2, "compression": 0}
        ro = nodes[0].smsgsend(address0, address1, msg_hex, False, 1, False, sendoptions)
        assert (ro["result"] == "Not Sent.")
        smsg_id = ro["msgid"]
        smsg_hex = ro["msg"]
        options = {"submitmsg": True, "rehashmsg": False}
        ro = nodes[1].smsgimport(smsg_hex, options)
        assert (ro["msgid"] == smsg_id)
        ro = nodes[1].smsginbox()
        assert (ro["messages"][0]["from"] == address0)
        assert (ro["messages"][0]["text"] == msg)

        msg: str = "Test 1->0, no pk."
        ro = nodes[1].smsgsend(address1, address0, msg)
        assert ("Public key not in database" in ro["error"])

        outbox_before = nodes[1].smsgoutbox()
        sendoptions = {"savemsg": False,}
        ro = nodes[1].smsgsend(address1, address0_pk, msg, False, 1, False, sendoptions)
        assert (ro["result"] == "Sent.")

        outbox_after = nodes[1].smsgoutbox()
        assert len(outbox_before["messages"]) == len(outbox_after["messages"])

        self.log.info('Testing smsgexpire')
        options = {'encoding': 'none', 'updatestatus': False}
        inbox_msgs = nodes[1].smsginbox('all', '', options)['messages']
        outbox_msgs = nodes[1].smsgoutbox('all', '', options)['messages']
        num_inbox = len(inbox_msgs)
        num_outbox = len(outbox_msgs)
        assert (num_inbox > 0 and num_outbox > 0)
        expire_times = [m['sent'] + m['ttl'] for m in inbox_msgs + outbox_msgs]

        ro = nodes[1].smsgexpire(min(expire_times), {'dry_run': True})
        assert (ro['num_expired'] == 0)
        ro = nodes[1].smsgexpire(min(expire_times) + 1, {'dry_run': True})
        assert (ro['num_expired'] > 0)
        assert (nodes[1].smsginbox('count')['num_messages'] == num_inbox)
        assert (nodes[1].smsgoutbox('count')['num_messages'] == num_outbox)

        ro = nodes[1].smsgexpire(max(expire_times) + 1, {'outbox': False})
        assert (ro['expired_inbox'] == num_inbox)
        assert (ro['expired_outbox'] == 0)
        assert (nodes[1].smsginbox('count')['num_messages'] == 0)
        assert (nodes[1].smsgoutbox('count')['num_messages'] == num_outbox)

        ro = nodes[1].smsgexpire(max(expire_times) + 1)
        assert (ro['expired_inbox'] == 0)
        assert (ro['expired_outbox'] == num_outbox)
        assert (ro['num_expired'] == num_outbox)
        assert (nodes[1].smsgoutbox('count')['num_messages'] == 0)

        self.log.info('Test smsg version 2.3')
        nodes[1].smsgaddaddress(address0, address0_pk)
        assert_raises_rpc_error(-8, 'free messages only', nodes[1].smsgsend, address1, address0, 'Paid', True, 1, False, {'smsg_version': '2.3'})
        assert_raises_rpc_error(-8, 'Unknown smsg_version', nodes[1].smsgsend, address1, address0, 'Text', False, 1, False, {'smsg_version': '2.2'})
        assert_raises_rpc_error(-8, 'without compression', nodes[1].smsgsend, address1, address0, 'Text', False, 1, False, {'smsg_version': '2.3', 'compression': 1})
        assert_raises_rpc_error(-8, 'without compression', nodes[1].smsgsend, address1, address0, 'Text', False, 1, False, {'smsg_version': '2.3', 'payload_format_version': 1})

        def inbox_message(node, msgid):
            for m in node.smsginbox('all', '', {'updatestatus': False})['messages']:
                if m['msgid'] == msgid:
                    return m
            return None

        sent = {}
        for smsg_version in ('2.1', '2.3'):
            text = 'Version %s 1->0.' % smsg_version
            ro = nodes[1].smsgsend(address1, address0, text, False, 1, False, {'smsg_version': smsg_version})
            assert (ro['result'] == 'Sent.')
            msgid = ro['msgid']
            self.wait_until(lambda: inbox_message(nodes[0], msgid) is not None)
            msg = inbox_message(nodes[0], msgid)
            expect_version = '02' + smsg_version[2:].zfill(2)
            assert (msg['version'] == expect_version)
            assert (msg['text'] == text)
            assert (msg['from'] == address1)
            outbox = [m for m in nodes[1].smsgoutbox('all', '', {'updatestatus': False})['messages'] if m['msgid'] == msgid]
            assert (len(outbox) == 1 and outbox[0]['version'] == expect_version and outbox[0]['text'] == text)
            sent[smsg_version] = bytes.fromhex(nodes[0].smsg(msgid, {'export': True})['raw'])

        def with_ttl(raw, ttl):
            msg = raw[:19] + struct.pack('<I', ttl) + raw[23:]
            checksum = hmac.new(msg[4:8] * 8, msg[4:], hashlib.sha256).digest()[:4]
            return checksum + msg[4:]

        # 2.1's mac doesn't cover the ttl, 2.3's does
        raw = sent['2.1']
        ro = nodes[0].smsgimport(with_ttl(raw, struct.unpack('<I', raw[19:23])[0] + 1).hex())
        assert (inbox_message(nodes[0], ro['msgid']) is not None)
        raw = sent['2.3']
        assert_raises_rpc_error(-1, 'Message not received', nodes[0].smsgimport, with_ttl(raw, struct.unpack('<I', raw[19:23])[0] + 1).hex())


if __name__ == '__main__':
    SmsgTest().main()
