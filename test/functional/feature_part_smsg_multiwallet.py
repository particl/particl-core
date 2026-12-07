#!/usr/bin/env python3
# Copyright (c) 2019 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import time

from test_framework.test_particl import ParticlTestFramework
from test_framework.authproxy import JSONRPCException


class SmsgMultiWalletTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True  # Don't copy from cache
        self.num_nodes = 3
        self.extra_args = [ ['-debug', '-reservebalance=10000000'] for i in range(self.num_nodes) ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes_bi(0, 1)
        self.connect_nodes_bi(0, 2)

    def run_test(self):
        nodes = self.nodes

        self.import_genesis_coins_a(nodes[0])
        self.import_genesis_coins_b(nodes[1])

        nodes[2].extkeyimportmaster(nodes[2].mnemonic('new')['master'])

        address0 = nodes[0].getnewaddress()
        nodes[1].smsgaddaddress(address0, nodes[0].getaddressinfo(address0)['pubkey'])
        address1 = nodes[1].getnewaddress()
        nodes[1].smsgaddlocaladdress(address1)
        nodes[2].smsgaddaddress(address1, nodes[1].smsglocalkeys()['wallet_keys'][0]['public_key'])


        nodes[2].createwallet('wallet_2')
        w1 = nodes[2].get_wallet_rpc('default_wallet')
        w2 = nodes[2].get_wallet_rpc('wallet_2')
        w2.extkeyimportmaster(nodes[2].mnemonic('new')['master'])
        w2.encryptwallet('qwerty234')

        smsg_info = nodes[2].smsggetinfo()
        assert (len(smsg_info['enabled_wallets']) == 2)

        address2_1 = w1.getnewaddress()
        address2_1_info = w1.getaddressinfo(address2_1)
        address2_2 = w2.getnewaddress()
        address2_2_info = w2.getaddressinfo(address2_2)
        nodes[2].smsgaddlocaladdress(address2_1)
        nodes[2].smsgaddlocaladdress(address2_2)

        addr2_1_sx = w1.getnewstealthaddress()
        dest2_3 = w1.derivefromstealthaddress(addr2_1_sx)
        dest2_3 = w1.derivefromstealthaddress(addr2_1_sx, dest2_3['ephemeral_pubkey'])
        pubkey2_3 = dest2_3['pubkey']
        privkey2_3 = dest2_3['privatekey']
        address2_3 = dest2_3['address']
        nodes[2].smsgimportprivkey(privkey2_3, 'smsg test address2_3')

        nodes[1].smsgaddaddress(address2_1, address2_1_info['pubkey'])
        nodes[1].smsgaddaddress(address2_2, address2_2_info['pubkey'])
        nodes[1].smsgaddaddress(address2_3, pubkey2_3)

        nodes[1].smsgsend(address1, address0, 'test 1->0')

        nodes[1].smsgsend(address1, address2_1, 'test 1')
        nodes[1].smsgsend(address1, address2_2, 'test 2')
        nodes[1].smsgsend(address1, address2_3, 'test 3')

        i = 0
        for i in range(20):
            ro = nodes[2].smsginbox()
            if len(ro['messages']) > 1:
                break
            time.sleep(1)
        assert (i < 19)

        assert (len(ro['messages']) == 2)

        w2.walletpassphrase('qwerty234', 30)

        i = 0
        for i in range(20):
            ro = nodes[2].smsginbox()
            if len(ro['messages']) > 0:
                break
            time.sleep(1)
        assert (i < 19)

        assert (len(ro['messages']) == 1)

        self.log.info('Test smsgsend with coincontrol')
        w2.walletlock()
        nodes[1].sendtoaddress(address2_2, 0.0001)  # Too small
        for i in range(5):
            nodes[1].sendtoaddress(address2_2, 1.0)

        self.sync_all()
        self.stakeBlocks(1)

        plain_unspent = w2.listunspent()
        assert (len(plain_unspent) == 6)

        for i in range(len(plain_unspent)):
            if plain_unspent[i]['amount'] < 1.0:
                cantspend = plain_unspent[i]
        spend = plain_unspent[2]
        if spend['amount'] < 1.0:
            spend = plain_unspent[3]

        nodes[2].smsgsetwallet('wallet_2')
        smsg_info = nodes[2].smsggetinfo()
        assert (smsg_info['active_wallet'] == 'wallet_2')

        coincontrol = {'inputs': [{'tx': spend['txid'], 'n': spend['vout']}]}
        sendoptions = {}
        msg = 'paid msg from locked wallet spending output {} {}'.format(spend['txid'], spend['vout'])

        # Fail sending from a locked wallet
        try:
            ro = nodes[2].smsgsend(address2_2, address1, msg, True, 6, False, sendoptions, coincontrol)
            raise AssertionError('Should have failed.')
        except JSONRPCException as e:
            assert ('Wallet locked' in e.error['message'])

        # Allow testing fees from a locked wallet - if address isn't in a locked wallet
        ro = nodes[2].smsgsend(address2_3, address1, msg, True, 6, True, sendoptions, coincontrol)
        assert (ro['result'] == 'Not Sent.')
        assert (ro['fee'] > 0.00137)

        # Check funding fails if coincontrol inputs are too low
        coincontrol = {'inputs': [{'tx': cantspend['txid'], 'n': cantspend['vout']}], 'allow_other_inputs': False}
        ro = nodes[2].smsgsend(address2_3, address1, msg, True, 6, True, sendoptions, coincontrol)
        assert ('Insufficient funds' in ro['error'])

        # Pass if allowed to pick extra outputs
        ro = nodes[2].smsgsend(address2_3, address1, msg, True, 6, True, sendoptions)
        assert (ro['fee'] > 0.00137)

        # Should send if unlocked
        w2.walletpassphrase('qwerty234', 30)
        coincontrol = {'inputs': [{'tx': spend['txid'], 'n': spend['vout']}]}
        send_receipt = nodes[2].smsgsend(address2_2, address1, msg, True, 6, False, sendoptions, coincontrol)
        assert (send_receipt['result'] == 'Sent.')
        assert (send_receipt['fee'] > 0.00137)

        fund_tx = nodes[2].getrawtransaction(send_receipt['txid'], True)
        assert (len(fund_tx['vin']) == 1)
        assert (fund_tx['vin'][0]['txid'] == spend['txid'])
        assert (fund_tx['vin'][0]['vout'] == spend['vout'])

        self.sync_all()
        self.stakeBlocks(1)

        for i in range(20):
            ro = nodes[1].smsginbox()
            if len(ro['messages']) > 0:
                break
            time.sleep(1)
        assert (i < 19)

        assert (len(ro['messages']) == 1)
        assert (ro['messages'][0]['text'] == msg)

        self.log.info('Test a message for a locked wallet survives another wallet unlocking')
        nodes[2].createwallet('wallet_3')
        w3 = nodes[2].get_wallet_rpc('wallet_3')
        w3.extkeyimportmaster(nodes[2].mnemonic('new')['master'])
        w3.encryptwallet('qwerty345')
        address3 = w3.getnewaddress()
        nodes[2].smsgaddlocaladdress(address3)
        nodes[1].smsgaddaddress(address3, w3.getaddressinfo(address3)['pubkey'])
        w2.walletlock()

        for addr_to, text in ((address3, 'test 5'), (address2_2, 'test 4')):
            with nodes[2].assert_debug_log(['storing message to scan later'], timeout=20):
                nodes[1].smsgsend(address1, addr_to, text)

        def inbox_has(text):
            return any(m.get('text') == text for m in nodes[2].smsginbox('all')['messages'])

        w2.walletpassphrase('qwerty234', 30)
        self.wait_until(lambda: inbox_has('test 4'))
        assert not inbox_has('test 5')
        w3.walletpassphrase('qwerty345', 30)
        self.wait_until(lambda: inbox_has('test 5'))

        self.log.info('Done.')


if __name__ == '__main__':
    SmsgMultiWalletTest().main()
