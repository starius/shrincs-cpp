    struct GateNode
    {
        GateType mType;
        std::array<GateNode*, 2> mInputs;
        i64 mNewOutput = -1;
    };

    void BetaCircuit::writeBristol(std::ostream& out)const
    {
        if (mInputs.size() != 2)
            throw std::runtime_error("bristol only supports two inputs. Merge into for a single party...");


        auto inputCount = (mInputs[0].size() + mInputs[1].size());
        auto numOut = 0ull;
        for (auto o : mOutputs)
            numOut += o.size();
        //auto internalCount = mWireCount - inputCount - numOut;


        std::list<GateNode> nodes;
        std::vector<GateNode*> wireOwners(mWireCount, nullptr);

        for (u64 i = 0; i < inputCount; ++i)
        {
            nodes.emplace_back();
            nodes.back().mNewOutput = i;
            wireOwners[i] = &nodes.back();
        }

        GateNode* constZeroNode = nullptr;
        GateNode* constOneNode = nullptr;

        auto makeNode = [&](GateType type, GateNode* in0, GateNode* in1 = nullptr)
        {
            nodes.emplace_back();
            auto node = &nodes.back();
            node->mType = type;
            node->mInputs[0] = in0;
            node->mInputs[1] = in1;
            return node;
        };

        auto makeNot = [&](GateNode* in0)
        {
            return makeNode(GateType::na, in0);
        };

        auto makeAnd = [&](GateNode* in0, GateNode* in1)
        {
            return makeNode(GateType::And, in0, in1);
        };

        auto makeXor = [&](GateNode* in0, GateNode* in1)
        {
            return makeNode(GateType::Xor, in0, in1);
        };

        auto makeCopy = [&](GateNode* in0)
        {
            return makeNot(makeNot(in0));
        };

        auto getConstNode = [&](bool one)
        {
            auto*& cached = one ? constOneNode : constZeroNode;
            if (cached == nullptr)
            {
                auto* base = wireOwners[0];
                if (base == nullptr)
                    throw std::runtime_error("bristol export requires at least one input wire");

                if (constZeroNode == nullptr)
                    constZeroNode = makeXor(base, base);
                if (constOneNode == nullptr)
                    constOneNode = makeNot(constZeroNode);

                cached = one ? constOneNode : constZeroNode;
            }
            return cached;
        };

        auto getWireOwner = [&](u64 wireIdx)
        {
            auto* owner = wireOwners[wireIdx];
            if (owner != nullptr)
                return owner;

            switch (mWireFlags[wireIdx])
            {
            case BetaWireFlag::Zero:
                owner = getConstNode(false);
                wireOwners[wireIdx] = owner;
                return owner;
            case BetaWireFlag::One:
                owner = getConstNode(true);
                wireOwners[wireIdx] = owner;
                return owner;
            default:
                throw std::runtime_error("unsupported wire flag in bristol export. " LOCATION);
            }
        };

        auto makeOr = [&](GateNode* in0, GateNode* in1)
        {
            auto* xorNode = makeXor(in0, in1);
            auto* andNode = makeAnd(in0, in1);
            return makeXor(xorNode, andNode);
        };

        for (u64 i = 0; i < mGates.size(); ++i)
        {
            auto* in0 = getWireOwner(mGates[i].mInput[0]);
            auto* in1 = getWireOwner(mGates[i].mInput[1]);
            GateNode* outNode = nullptr;

            switch (mGates[i].mType)
            {
            case GateType::And:
            case GateType::Xor:
            {
                outNode = makeNode(mGates[i].mType, in0, in1);
                break;
            }
            case GateType::na:
            {
                outNode = makeNot(in0);
                break;
            }
            case GateType::nb:
                outNode = makeNot(in1);
                break;
            case GateType::a:
                outNode = makeCopy(in0);
                break;
            case GateType::b:
                outNode = makeCopy(in1);
                break;
            case GateType::Nxor:
            {
                outNode = makeNot(makeXor(in0, in1));
                break;
            }
            case GateType::Nand:
                outNode = makeNot(makeAnd(in0, in1));
                break;
            case GateType::nb_And:
                outNode = makeAnd(in0, makeNot(in1));
                break;
            case GateType::na_And:
                outNode = makeAnd(makeNot(in0), in1);
                break;
            case GateType::Or:
                outNode = makeOr(in0, in1);
                break;
            case GateType::Nor:
                outNode = makeNot(makeOr(in0, in1));
                break;
            case GateType::nb_Or:
                outNode = makeOr(in0, makeNot(in1));
                break;
            case GateType::na_Or:
                outNode = makeOr(makeNot(in0), in1);
                break;
            case GateType::Zero:
                outNode = getConstNode(false);
                break;
            case GateType::One:
                outNode = getConstNode(true);
                break;
            default:
                std::cout << gateToString(mGates[i].mType) << " not supported" << std::endl;
                throw std::runtime_error("Currently only supports {AND, XOR, NXOR, NOT, Copy} gates. " LOCATION);
                break;
            }

            wireOwners[mGates[i].mOutput] = outNode;
        }

        for (u64 i = 0; i < mOutputs.size(); ++i)
        {
            for (u64 j = 0; j < mOutputs[i].size(); ++j)
            {
                if (isInvert(mOutputs[i].mWires[j]))
                {
                    nodes.emplace_back();
                    auto node = &nodes.back();

                    node->mInputs[0] = wireOwners[mOutputs[i].mWires[j]];
                    node->mType = GateType::na;
                    wireOwners[mOutputs[i].mWires[j]] = node;
                }
            }
        }

        auto gateCount = nodes.size() - inputCount;
        u64 nextWire = nodes.size() - numOut;
        for (u64 i = 0; i < mOutputs.size(); ++i)
        {
            for (u64 j = 0; j < mOutputs[i].size(); ++j)
            {
                auto node = wireOwners[mOutputs[i].mWires[j]];
                node->mNewOutput = nextWire++;
            }
        }

        nextWire = inputCount;

        out << gateCount << " " << nodes.size() << "\n";
        out << mInputs[0].size() << " " << mInputs[1].size() << " " << numOut << "\n\n";


        u64 inIdx0, inIdx1, outIdx;
        auto nodeIter = nodes.begin();
        std::advance(nodeIter, inputCount);
        for (u64 i = inputCount; i < nodes.size(); ++i, ++nodeIter)
        {
            if (nodeIter->mNewOutput == -1)
                nodeIter->mNewOutput = nextWire++;

            inIdx0 = nodeIter->mInputs[0]->mNewOutput;
            outIdx = nodeIter->mNewOutput;

            switch (nodeIter->mType)
            {
            case GateType::And:
                inIdx1 = nodeIter->mInputs[1]->mNewOutput;
                out << "2 1 " << inIdx0 << " " << inIdx1 << " " << outIdx << " AND\n";
                break;
            case GateType::Xor:
                inIdx1 = nodeIter->mInputs[1]->mNewOutput;
                out << "2 1 " << inIdx0 << " " << inIdx1 << " " << outIdx << " XOR\n";
                break;
            case GateType::na:
                out << "1 1 " << inIdx0 << " " << outIdx << " INV\n";
                break;
            default:
                throw RTE_LOC;
            }
        }

    }
