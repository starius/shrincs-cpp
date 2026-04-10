#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Base/BaseOT.h"
#include "libOTe/Tools/Coproto.h"
#include "libOTe/TwoChooseOne/Kos/KosOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Kos/KosOtExtSender.h"
#include "macoro/sync_wait.h"
#include "macoro/task.h"
#include "macoro/when_all.h"

namespace {
    template <typename LeftTask, typename RightTask>
    void run_pair(LeftTask left, RightTask right)
    {
        auto results = macoro::sync_wait(macoro::when_all_ready(std::move(left), std::move(right)));

        std::string left_error;
        std::string right_error;
        bool threw = false;

        try {
            std::get<0>(results).result();
        } catch (const std::exception& ex) {
            left_error = ex.what();
            threw = true;
        }

        try {
            std::get<1>(results).result();
        } catch (const std::exception& ex) {
            right_error = ex.what();
            threw = true;
        }

        if (threw) {
            throw std::runtime_error(
                "two-party libOTe run failed\nleft:\n" + left_error + "\nright:\n" + right_error);
        }
    }

    void verify_ot_outputs(
        const osuCrypto::BitVector& choices,
        const std::vector<osuCrypto::block>& received,
        const std::vector<std::array<osuCrypto::block, 2>>& sent)
    {
        if (received.size() != sent.size() || received.size() != choices.size()) {
            throw std::runtime_error("mismatched OT vector sizes");
        }

        for (std::uint64_t i = 0; i < received.size(); ++i) {
            const auto choice = static_cast<std::size_t>(choices[i]);
            if (received[i] != sent[i][choice]) {
                throw std::runtime_error("OT receiver output mismatch at index " + std::to_string(i));
            }
            if (received[i] == sent[i][choice ^ 1]) {
                throw std::runtime_error("OT receiver learned both messages at index " + std::to_string(i));
            }
        }
    }

    void run_base_ot_smoke()
    {
        using namespace osuCrypto;

        constexpr std::uint64_t kBaseCount = 128;

        auto sockets = cp::LocalAsyncSocket::makePair();
        DefaultBaseOT sender;
        DefaultBaseOT receiver;

        PRNG sender_prng(toBlock(0x12345678ULL, 0xA1A2A3A4ULL));
        PRNG receiver_prng(toBlock(0xCAFEBABELL, 0x0BADC0DEULL));

        std::vector<std::array<block, 2>> send_messages(kBaseCount);
        std::vector<block> received_messages(kBaseCount);
        BitVector choices(kBaseCount);
        choices.randomize(receiver_prng);

        run_pair(
            sender.send(send_messages, sender_prng, sockets[0]),
            receiver.receive(choices, received_messages, receiver_prng, sockets[1]));

        verify_ot_outputs(choices, received_messages, send_messages);
    }

    void run_kos_ot_smoke()
    {
        using namespace osuCrypto;

        constexpr std::uint64_t kOtCount = 1024;

        KosOtExtSender sender;
        KosOtExtReceiver receiver;

        PRNG sender_prng(toBlock(0x11112222ULL, 0x33334444ULL));
        PRNG receiver_prng(toBlock(0x55556666ULL, 0x77778888ULL));

        {
            auto sockets = cp::LocalAsyncSocket::makePair();
            run_pair(
                receiver.genBaseOts(receiver_prng, sockets[0]),
                sender.genBaseOts(sender_prng, sockets[1]));
        }

        auto sockets = cp::LocalAsyncSocket::makePair();

        BitVector choices(kOtCount);
        choices.randomize(receiver_prng);

        std::vector<block> received_messages(kOtCount);
        std::vector<std::array<block, 2>> send_messages(kOtCount);

        run_pair(
            receiver.receive(choices, received_messages, receiver_prng, sockets[0]),
            sender.send(send_messages, sender_prng, sockets[1]));

        verify_ot_outputs(choices, received_messages, send_messages);
    }
}

int main()
{
    try {
        run_base_ot_smoke();
        run_kos_ot_smoke();

        std::cout << "base_ot=ok\n";
        std::cout << "kos_ot=ok\n";
        std::cout << "base_ot_type=MR_KYBER_default\n";
        std::cout << "ot_extension=KOS\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "mpc_ot_smoke failed: " << ex.what() << '\n';
        return 1;
    }
}
