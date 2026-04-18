package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/compiler"
	"github.com/markkurossi/mpc/compiler/utils"
	"github.com/markkurossi/mpc/env"
	"github.com/markkurossi/mpc/ot"
	"github.com/markkurossi/mpc/p2p"
	"github.com/markkurossi/mpc/types"
)

const (
	helloVersion       = 1
	classicalBackendID = "low-round-ref-gc/co-cot-malicious/classical-base-ot"
	pqBridgeBackendID  = "low-round-ref-gc/libote-kos-malicious/mr_kyber-base-ot"
	otHelperTimeout    = 30 * time.Second
)

type args struct {
	partyIndex     int
	bindAddr       string
	peerAddr       string
	certPath       string
	keyPath        string
	peerCertPath   string
	keyIDHex       string
	pkSeedHex      string
	messageHex     string
	prfShareHex    string
	verbose        bool
	otBackend      string
	otHelperPath   string
	otBindAddr     string
	otPeerAddr     string
	otCertPath     string
	otKeyPath      string
	otPeerCert     string
	emitBristol    string
	emitEMPBristol string
}

type hello struct {
	version     byte
	partyIndex  byte
	keyID       [32]byte
	payloadHash [32]byte
	kernelHash  [32]byte
	backendHash [32]byte
}

type metrics struct {
	compileMS    int64
	connectMS    int64
	protoMS      int64
	totalMS      int64
	sentBytes    uint64
	recvdBytes   uint64
	flushes      uint64
	otSentBytes  uint64
	otRecvdBytes uint64
	otConnectMS  int64
	otBaseOTMS   int64
	otTransferMS int64
	otTotalMS    int64
	gates        int
	wires        int
}

type backendSecurity struct {
	name                   string
	pqFriendlyOT           bool
	maliciousOT            bool
	authenticatedGarbledGC bool
}

type otHelperMetrics struct {
	backend    string
	baseOT     string
	extension  string
	connectMS  int64
	baseOTMS   int64
	transferMS int64
	totalMS    int64
	sentBytes  uint64
	recvdBytes uint64
}

type otBackendChoice struct {
	id       string
	security backendSecurity
	ot       ot.OT
}

//go:embed prf_msg.mpcl
var prfMsgSource string

//go:embed mpclpkg/crypto/sha256/*
var spikeAssets embed.FS

func referenceBackendSecurity() backendSecurity {
	return backendSecurity{
		name:                   "LowRoundGarbledRef_ClassicalCO_COTMalicious",
		pqFriendlyOT:           false,
		maliciousOT:            true,
		authenticatedGarbledGC: false,
	}
}

func pqBridgeBackendSecurity() backendSecurity {
	return backendSecurity{
		name:                   "LowRoundGarbledRef_LibOteKosMrKyber",
		pqFriendlyOT:           true,
		maliciousOT:            true,
		authenticatedGarbledGC: false,
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := parseArgs()
	if err != nil {
		return err
	}

	if cfg.emitBristol != "" {
		return emitBristolCircuit(cfg.emitBristol)
	}
	if cfg.emitEMPBristol != "" {
		return emitEMPBristolCircuit(cfg.emitEMPBristol)
	}

	keyID, err := decodeHexFixed("key-id", cfg.keyIDHex, 32)
	if err != nil {
		return err
	}
	pkSeed, err := decodeHexFixed("pk-seed", cfg.pkSeedHex, 16)
	if err != nil {
		return err
	}
	message, err := decodeHexFixed("message", cfg.messageHex, 32)
	if err != nil {
		return err
	}
	prfShare, err := decodeHexFixed("prf-share", cfg.prfShareHex, 16)
	if err != nil {
		return err
	}

	totalStart := time.Now()
	pkgDir, cleanup, err := materializeMPCLPkg()
	if err != nil {
		return err
	}
	defer cleanup()

	circ, compileDur, err := compileCircuit(pkgDir)
	if err != nil {
		return err
	}
	kernelHash, err := computeKernelHash()
	if err != nil {
		return err
	}
	backendChoice, err := buildOTBackend(cfg)
	if err != nil {
		return err
	}
	backendHash := sha256.Sum256([]byte(backendChoice.id))
	security := backendChoice.security

	keyIDArr := toArray32(keyID)
	payloadHash := sha256.Sum256(append(append([]byte{}, pkSeed...), message...))
	localHello := hello{
		version:     helloVersion,
		partyIndex:  byte(cfg.partyIndex),
		keyID:       keyIDArr,
		payloadHash: payloadHash,
		kernelHash:  kernelHash,
		backendHash: backendHash,
	}

	connectStart := time.Now()
	rawConn, err := openTLSSession(cfg)
	if err != nil {
		return err
	}
	defer rawConn.Close()

	if err := exchangeHello(rawConn, localHello); err != nil {
		return err
	}
	connectDur := time.Since(connectStart)

	conn := p2p.NewConn(rawConn)
	defer conn.Close()

	var (
		result []*big.Int
	)
	protoStart := time.Now()
	if cfg.partyIndex == 0 {
		inputs, err := circ.Inputs[0].Parse([]string{
			"0x" + hex.EncodeToString(pkSeed),
			"0x" + hex.EncodeToString(message),
			"0x" + hex.EncodeToString(prfShare),
		})
		if err != nil {
			return fmt.Errorf("parse garbler inputs: %w", err)
		}
		result, err = circuit.Garbler(
			&env.Config{},
			conn,
			backendChoice.ot,
			circ,
			inputs,
			cfg.verbose)
		if err != nil {
			return err
		}
	} else {
		inputs, err := circ.Inputs[1].Parse([]string{
			"0x" + hex.EncodeToString(prfShare),
		})
		if err != nil {
			return fmt.Errorf("parse evaluator inputs: %w", err)
		}
		result, err = circuit.Evaluator(
			conn,
			backendChoice.ot,
			circ,
			inputs,
			cfg.verbose)
		if err != nil {
			return err
		}
	}
	protoDur := time.Since(protoStart)

	rBytes, err := decodeCircuitOutput(circ, result)
	if err != nil {
		return err
	}

	m := metrics{
		compileMS:  compileDur.Milliseconds(),
		connectMS:  connectDur.Milliseconds(),
		protoMS:    protoDur.Milliseconds(),
		totalMS:    time.Since(totalStart).Milliseconds(),
		sentBytes:  conn.Stats.Sent.Load(),
		recvdBytes: conn.Stats.Recvd.Load(),
		flushes:    conn.Stats.Flushed.Load(),
		gates:      circ.NumGates,
		wires:      int(circ.NumWires),
	}
	if recorder, ok := backendChoice.ot.(otMetricsRecorder); ok {
		helperMetrics := recorder.OTMetrics()
		m.otSentBytes = helperMetrics.sentBytes
		m.otRecvdBytes = helperMetrics.recvdBytes
		m.otConnectMS = helperMetrics.connectMS
		m.otBaseOTMS = helperMetrics.baseOTMS
		m.otTransferMS = helperMetrics.transferMS
		m.otTotalMS = helperMetrics.totalMS
	}

	fmt.Println(hex.EncodeToString(rBytes))
	fmt.Fprintf(os.Stderr, "backend=%s\n", security.name)
	fmt.Fprintf(os.Stderr, "backend_id=%s\n", backendChoice.id)
	fmt.Fprintf(os.Stderr, "pq_friendly_ot=%t\n", security.pqFriendlyOT)
	fmt.Fprintf(os.Stderr, "malicious_ot=%t\n", security.maliciousOT)
	fmt.Fprintf(os.Stderr, "authenticated_garbled_gc=%t\n",
		security.authenticatedGarbledGC)
	fmt.Fprintf(os.Stderr, "security_target_pq_malicious_abort=%t\n",
		security.pqFriendlyOT &&
			security.maliciousOT &&
			security.authenticatedGarbledGC)
	fmt.Fprintf(os.Stderr, "compile_ms=%d\n", m.compileMS)
	fmt.Fprintf(os.Stderr, "connect_ms=%d\n", m.connectMS)
	fmt.Fprintf(os.Stderr, "protocol_ms=%d\n", m.protoMS)
	fmt.Fprintf(os.Stderr, "total_ms=%d\n", m.totalMS)
	fmt.Fprintf(os.Stderr, "sent_bytes=%d\n", m.sentBytes)
	fmt.Fprintf(os.Stderr, "received_bytes=%d\n", m.recvdBytes)
	fmt.Fprintf(os.Stderr, "total_bytes=%d\n",
		m.sentBytes+m.recvdBytes+m.otSentBytes+m.otRecvdBytes)
	fmt.Fprintf(os.Stderr, "flushes=%d\n", m.flushes)
	if security.pqFriendlyOT {
		fmt.Fprintf(os.Stderr, "ot_connect_ms=%d\n", m.otConnectMS)
		fmt.Fprintf(os.Stderr, "ot_base_ot_ms=%d\n", m.otBaseOTMS)
		fmt.Fprintf(os.Stderr, "ot_transfer_ms=%d\n", m.otTransferMS)
		fmt.Fprintf(os.Stderr, "ot_total_ms=%d\n", m.otTotalMS)
		fmt.Fprintf(os.Stderr, "ot_sent_bytes=%d\n", m.otSentBytes)
		fmt.Fprintf(os.Stderr, "ot_received_bytes=%d\n", m.otRecvdBytes)
	}
	fmt.Fprintf(os.Stderr, "gates=%d\n", m.gates)
	fmt.Fprintf(os.Stderr, "wires=%d\n", m.wires)

	return nil
}

func emitBristolCircuit(path string) error {
	pkgDir, cleanup, err := materializeMPCLPkg()
	if err != nil {
		return err
	}
	defer cleanup()

	circ, _, err := compileCircuit(pkgDir)
	if err != nil {
		return err
	}

	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()

	if err := circ.MarshalBristol(out); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "emit_bristol_path=%s\n", path)
	fmt.Fprintf(os.Stderr, "emit_bristol_gates=%d\n", circ.NumGates)
	fmt.Fprintf(os.Stderr, "emit_bristol_wires=%d\n", circ.NumWires)
	if len(circ.Inputs) >= 2 {
		fmt.Fprintf(os.Stderr, "emit_bristol_input0_bits=%d\n",
			circ.Inputs[0].Type.Bits)
		fmt.Fprintf(os.Stderr, "emit_bristol_input1_bits=%d\n",
			circ.Inputs[1].Type.Bits)
	}
	if len(circ.Outputs) >= 1 {
		fmt.Fprintf(os.Stderr, "emit_bristol_output_bits=%d\n",
			circ.Outputs[0].Type.Bits)
	}
	return nil
}

func emitEMPBristolCircuit(path string) error {
	pkgDir, cleanup, err := materializeMPCLPkg()
	if err != nil {
		return err
	}
	defer cleanup()

	circ, _, err := compileCircuit(pkgDir)
	if err != nil {
		return err
	}
	if len(circ.Inputs) != 2 || len(circ.Outputs) != 1 {
		return fmt.Errorf("emp bristol export expects exactly 2 inputs and 1 output")
	}

	out, err := os.Create(path)
	if err != nil {
		return err
	}

	if _, err := fmt.Fprintf(out, "%d %d\n", circ.NumGates, circ.NumWires); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := fmt.Fprintf(out, "%d %d %d\n\n",
		circ.Inputs[0].Type.Bits,
		circ.Inputs[1].Type.Bits,
		circ.Outputs[0].Type.Bits); err != nil {
		_ = out.Close()
		return err
	}
	for _, g := range circ.Gates {
		if _, err := fmt.Fprintf(out, "%d 1", len(g.Inputs())); err != nil {
			_ = out.Close()
			return err
		}
		for _, w := range g.Inputs() {
			if _, err := fmt.Fprintf(out, " %d", w); err != nil {
				_ = out.Close()
				return err
			}
		}
		if _, err := fmt.Fprintf(out, " %d %s\n", g.Output, g.Op); err != nil {
			_ = out.Close()
			return err
		}
	}
	if err := out.Close(); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "emit_emp_bristol_path=%s\n", path)
	fmt.Fprintf(os.Stderr, "emit_emp_bristol_gates=%d\n", circ.NumGates)
	fmt.Fprintf(os.Stderr, "emit_emp_bristol_wires=%d\n", circ.NumWires)
	fmt.Fprintf(os.Stderr, "emit_emp_bristol_input0_bits=%d\n",
		circ.Inputs[0].Type.Bits)
	fmt.Fprintf(os.Stderr, "emit_emp_bristol_input1_bits=%d\n",
		circ.Inputs[1].Type.Bits)
	fmt.Fprintf(os.Stderr, "emit_emp_bristol_output_bits=%d\n",
		circ.Outputs[0].Type.Bits)
	return nil
}

func parseArgs() (args, error) {
	var cfg args
	flag.IntVar(&cfg.partyIndex, "party-index", -1, "party index: 0 garbler, 1 evaluator")
	flag.StringVar(&cfg.bindAddr, "bind", "", "listen address for party 1")
	flag.StringVar(&cfg.peerAddr, "peer", "", "peer address for party 0")
	flag.StringVar(&cfg.certPath, "cert", "", "local TLS certificate")
	flag.StringVar(&cfg.keyPath, "key", "", "local TLS private key")
	flag.StringVar(&cfg.peerCertPath, "peer-cert", "", "pinned peer certificate")
	flag.StringVar(&cfg.keyIDHex, "key-id-hex", "", "shared key id hex")
	flag.StringVar(&cfg.pkSeedHex, "pk-seed-hex", "", "pk_seed hex")
	flag.StringVar(&cfg.messageHex, "message-hex", "", "32-byte message hex")
	flag.StringVar(&cfg.prfShareHex, "prf-share-hex", "", "local prf share hex")
	flag.BoolVar(&cfg.verbose, "verbose", false, "enable upstream verbose output")
	flag.StringVar(&cfg.otBackend, "ot-backend", "classical",
		"OT backend: classical or pq-bridge")
	flag.StringVar(&cfg.otHelperPath, "ot-helper", "",
		"path to the pq OT helper for --ot-backend=pq-bridge")
	flag.StringVar(&cfg.otBindAddr, "ot-bind", "",
		"listen address for the pq OT helper on party 1")
	flag.StringVar(&cfg.otPeerAddr, "ot-peer", "",
		"peer address for the pq OT helper on party 0")
	flag.StringVar(&cfg.otCertPath, "ot-cert", "",
		"local TLS certificate for the pq OT helper, defaults to --cert")
	flag.StringVar(&cfg.otKeyPath, "ot-key", "",
		"local TLS private key for the pq OT helper, defaults to --key")
	flag.StringVar(&cfg.otPeerCert, "ot-peer-cert", "",
		"pinned peer certificate for the pq OT helper, defaults to --peer-cert")
	flag.StringVar(&cfg.emitBristol, "emit-bristol", "",
		"compile the embedded prf_msg kernel and write it as a Bristol circuit")
	flag.StringVar(&cfg.emitEMPBristol, "emit-emp-bristol", "",
		"compile the embedded prf_msg kernel and write it as an EMP-compatible Bristol circuit")
	flag.Parse()

	if cfg.emitBristol != "" || cfg.emitEMPBristol != "" {
		if cfg.emitBristol != "" && cfg.emitEMPBristol != "" {
			return cfg, errors.New("--emit-bristol and --emit-emp-bristol are mutually exclusive")
		}
		return cfg, nil
	}

	if cfg.partyIndex != 0 && cfg.partyIndex != 1 {
		return cfg, errors.New("--party-index must be 0 or 1")
	}
	if cfg.partyIndex == 0 && cfg.peerAddr == "" {
		return cfg, errors.New("--peer is required for party 0")
	}
	if cfg.partyIndex == 1 && cfg.bindAddr == "" {
		return cfg, errors.New("--bind is required for party 1")
	}
	if cfg.certPath == "" || cfg.keyPath == "" || cfg.peerCertPath == "" {
		return cfg, errors.New("--cert, --key, and --peer-cert are required")
	}
	if cfg.keyIDHex == "" || cfg.pkSeedHex == "" || cfg.messageHex == "" ||
		cfg.prfShareHex == "" {
		return cfg, errors.New("all hex inputs are required")
	}
	cfg.otBackend = strings.ToLower(strings.TrimSpace(cfg.otBackend))
	switch cfg.otBackend {
	case "classical", "pq-bridge":
	default:
		return cfg, errors.New("--ot-backend must be classical or pq-bridge")
	}
	if cfg.otCertPath == "" {
		cfg.otCertPath = cfg.certPath
	}
	if cfg.otKeyPath == "" {
		cfg.otKeyPath = cfg.keyPath
	}
	if cfg.otPeerCert == "" {
		cfg.otPeerCert = cfg.peerCertPath
	}
	if cfg.otBackend == "pq-bridge" {
		if cfg.otHelperPath == "" {
			return cfg, errors.New("--ot-helper is required for --ot-backend=pq-bridge")
		}
		if cfg.partyIndex == 0 && cfg.otPeerAddr == "" {
			return cfg, errors.New("--ot-peer is required for party 0 with pq-bridge")
		}
		if cfg.partyIndex == 1 && cfg.otBindAddr == "" {
			return cfg, errors.New("--ot-bind is required for party 1 with pq-bridge")
		}
	}
	return cfg, nil
}

func buildOTBackend(cfg args) (otBackendChoice, error) {
	switch cfg.otBackend {
	case "classical":
		return otBackendChoice{
			id:       classicalBackendID,
			security: referenceBackendSecurity(),
			ot:       ot.NewCOT(ot.NewCO(rand.Reader), rand.Reader, true, false),
		}, nil
	case "pq-bridge":
		return otBackendChoice{
			id:       pqBridgeBackendID,
			security: pqBridgeBackendSecurity(),
			ot: &pqBridgeOT{
				cfg: cfg,
			},
		}, nil
	default:
		return otBackendChoice{}, fmt.Errorf("unsupported ot backend %q", cfg.otBackend)
	}
}

type pqBridgeOT struct {
	cfg         args
	lastMetrics otHelperMetrics
}

type otMetricsRecorder interface {
	OTMetrics() otHelperMetrics
}

func (p *pqBridgeOT) InitSender(io ot.IO) error {
	if p.cfg.partyIndex != 0 {
		return errors.New("pq bridge sender initialized on wrong party")
	}
	return io.Flush()
}

func (p *pqBridgeOT) InitReceiver(io ot.IO) error {
	if p.cfg.partyIndex != 1 {
		return errors.New("pq bridge receiver initialized on wrong party")
	}
	return io.Flush()
}

func (p *pqBridgeOT) Send(wires []ot.Wire) error {
	input := make([]byte, 4+len(wires)*32)
	binary.BigEndian.PutUint32(input[:4], uint32(len(wires)))
	offset := 4
	var labelData ot.LabelData
	for _, wire := range wires {
		copy(input[offset:offset+16], wire.L0.Bytes(&labelData))
		offset += 16
		copy(input[offset:offset+16], wire.L1.Bytes(&labelData))
		offset += 16
	}

	_, stdout, stderr, err := runOTHelper(p.helperArgs("sender"), input)
	if err != nil {
		return fmt.Errorf("pq sender helper failed: %w", err)
	}
	if len(stdout) != 0 {
		return fmt.Errorf("pq sender helper produced unexpected stdout (%d bytes)", len(stdout))
	}
	metrics, err := parseOTHelperMetrics(stderr)
	if err != nil {
		return err
	}
	p.lastMetrics = metrics
	return nil
}

func (p *pqBridgeOT) Receive(flags []bool, result []ot.Label) error {
	if len(flags) != len(result) {
		return errors.New("flags/result length mismatch")
	}
	input := make([]byte, 4+len(flags))
	binary.BigEndian.PutUint32(input[:4], uint32(len(flags)))
	for i, flag := range flags {
		if flag {
			input[4+i] = 1
		}
	}

	metrics, stdout, stderr, err := runOTHelper(p.helperArgs("receiver"), input)
	if err != nil {
		return fmt.Errorf("pq receiver helper failed: %w", err)
	}
	if _, err := parseOTHelperMetrics(stderr); err != nil {
		return err
	}
	if metrics.backend == "" {
		return errors.New("pq receiver helper did not report backend metadata")
	}
	expected := len(result) * 16
	if len(stdout) != expected {
		return fmt.Errorf("pq receiver helper returned %d bytes, expected %d", len(stdout), expected)
	}
	for i := range result {
		result[i].SetBytes(stdout[i*16 : (i+1)*16])
	}
	p.lastMetrics = metrics
	return nil
}

func (p *pqBridgeOT) OTMetrics() otHelperMetrics {
	return p.lastMetrics
}

func (p *pqBridgeOT) helperArgs(role string) []string {
	args := []string{
		role,
		"--cert", p.cfg.otCertPath,
		"--key", p.cfg.otKeyPath,
		"--peer-cert", p.cfg.otPeerCert,
	}
	if role == "sender" {
		args = append(args, "--peer", p.cfg.otPeerAddr)
	} else {
		args = append(args, "--bind", p.cfg.otBindAddr)
	}
	return append([]string{p.cfg.otHelperPath}, args...)
}

func runOTHelper(argv []string, input []byte) (otHelperMetrics, []byte, []byte, error) {
	var zero otHelperMetrics
	ctx, cancel := context.WithTimeout(context.Background(), otHelperTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(input)

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return zero, nil, stderr.Bytes(),
			fmt.Errorf("%w: stderr=%s", err, strings.TrimSpace(stderr.String()))
	}
	metrics, err := parseOTHelperMetrics(stderr.Bytes())
	if err != nil {
		return zero, stdout.Bytes(), stderr.Bytes(), err
	}
	return metrics, stdout.Bytes(), stderr.Bytes(), nil
}

func parseOTHelperMetrics(stderr []byte) (otHelperMetrics, error) {
	var out otHelperMetrics
	for _, line := range strings.Split(strings.TrimSpace(string(stderr)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return out, fmt.Errorf("invalid ot helper metric line %q", line)
		}
		switch key {
		case "backend":
			out.backend = value
		case "base_ot":
			out.baseOT = value
		case "extension":
			out.extension = value
		case "connect_ms":
			if _, err := fmt.Sscanf(value, "%d", &out.connectMS); err != nil {
				return out, fmt.Errorf("parse connect_ms: %w", err)
			}
		case "base_ot_ms":
			if _, err := fmt.Sscanf(value, "%d", &out.baseOTMS); err != nil {
				return out, fmt.Errorf("parse base_ot_ms: %w", err)
			}
		case "transfer_ms":
			if _, err := fmt.Sscanf(value, "%d", &out.transferMS); err != nil {
				return out, fmt.Errorf("parse transfer_ms: %w", err)
			}
		case "total_ms":
			if _, err := fmt.Sscanf(value, "%d", &out.totalMS); err != nil {
				return out, fmt.Errorf("parse total_ms: %w", err)
			}
		case "sent_bytes":
			if _, err := fmt.Sscanf(value, "%d", &out.sentBytes); err != nil {
				return out, fmt.Errorf("parse sent_bytes: %w", err)
			}
		case "received_bytes":
			if _, err := fmt.Sscanf(value, "%d", &out.recvdBytes); err != nil {
				return out, fmt.Errorf("parse received_bytes: %w", err)
			}
		default:
			return out, fmt.Errorf("unknown ot helper metric %q", key)
		}
	}
	return out, nil
}

func decodeHexFixed(label, raw string, size int) ([]byte, error) {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "0x")
	if len(clean) != size*2 {
		return nil, fmt.Errorf("%s must be %d bytes", label, size)
	}
	data, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", label, err)
	}
	return data, nil
}

func toArray32(data []byte) [32]byte {
	var out [32]byte
	copy(out[:], data)
	return out
}

func materializeMPCLPkg() (string, func(), error) {
	root, err := os.MkdirTemp("", "shrincs-prfmsg-low-round-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		_ = os.RemoveAll(root)
	}

	files := []string{
		"mpclpkg/crypto/sha256/sum.mpcl",
		"mpclpkg/crypto/sha256/sha256.circ",
	}
	for _, rel := range files {
		data, err := spikeAssets.ReadFile(rel)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		target := filepath.Join(root, strings.TrimPrefix(rel, "mpclpkg/"))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			cleanup()
			return "", nil, err
		}
	}

	return root, cleanup, nil
}

func computeKernelHash() ([32]byte, error) {
	var zero [32]byte

	sumSource, err := spikeAssets.ReadFile("mpclpkg/crypto/sha256/sum.mpcl")
	if err != nil {
		return zero, err
	}
	circSource, err := spikeAssets.ReadFile("mpclpkg/crypto/sha256/sha256.circ")
	if err != nil {
		return zero, err
	}

	h := sha256.New()
	for _, chunk := range [][]byte{
		[]byte("prf_msg.mpcl"),
		[]byte(prfMsgSource),
		[]byte("sum.mpcl"),
		sumSource,
		[]byte("sha256.circ"),
		circSource,
	} {
		if _, err := h.Write(chunk); err != nil {
			return zero, err
		}
	}

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func compileCircuit(pkgDir string) (*circuit.Circuit, time.Duration, error) {
	params := utils.NewParams()
	defer params.Close()
	params.PkgPath = []string{pkgDir}

	start := time.Now()
	circ, _, err := compiler.New(params).Compile(prfMsgSource, nil)
	if err != nil {
		return nil, 0, err
	}
	return circ, time.Since(start), nil
}

func openTLSSession(cfg args) (*tls.Conn, error) {
	localCert, err := tls.LoadX509KeyPair(cfg.certPath, cfg.keyPath)
	if err != nil {
		return nil, fmt.Errorf("load local certificate: %w", err)
	}
	expectedPeerDigest, err := pinnedPeerDigest(cfg.peerCertPath)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{localCert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing peer certificate")
			}
			digest := sha256.Sum256(rawCerts[0])
			if digest != expectedPeerDigest {
				return errors.New("peer certificate pin mismatch")
			}
			_, err := x509.ParseCertificate(rawCerts[0])
			return err
		},
	}
	if cfg.partyIndex == 1 {
		tlsCfg.ClientAuth = tls.RequireAnyClientCert
		ln, err := tls.Listen("tcp", cfg.bindAddr, tlsCfg)
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		rawConn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		conn := rawConn.(*tls.Conn)
		if err := conn.Handshake(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}

	const (
		dialRetryWindow = 15 * time.Second
		dialRetrySleep  = 200 * time.Millisecond
	)

	deadline := time.Now().Add(dialRetryWindow)
	var lastErr error
	for {
		conn, err := tls.Dial("tcp", cfg.peerAddr, tlsCfg)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(dialRetrySleep)
	}
	return nil, lastErr
}

func pinnedPeerDigest(path string) ([32]byte, error) {
	var zero [32]byte
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return zero, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return zero, errors.New("peer certificate PEM is empty")
	}
	return sha256.Sum256(block.Bytes), nil
}

func exchangeHello(conn net.Conn, local hello) error {
	if err := writeHello(conn, local); err != nil {
		return err
	}
	remote, err := readHello(conn)
	if err != nil {
		return err
	}
	if remote.version != local.version {
		return errors.New("peer version mismatch")
	}
	if remote.partyIndex > 1 || remote.partyIndex == local.partyIndex {
		return errors.New("peer party index mismatch")
	}
	if remote.keyID != local.keyID {
		return errors.New("peer key id mismatch")
	}
	if remote.payloadHash != local.payloadHash {
		return errors.New("peer payload hash mismatch")
	}
	if remote.kernelHash != local.kernelHash {
		return errors.New("peer kernel hash mismatch")
	}
	if remote.backendHash != local.backendHash {
		return errors.New("peer backend hash mismatch")
	}
	return nil
}

func writeHello(w io.Writer, h hello) error {
	var buf [130]byte
	buf[0] = h.version
	buf[1] = h.partyIndex
	copy(buf[2:34], h.keyID[:])
	copy(buf[34:66], h.payloadHash[:])
	copy(buf[66:98], h.kernelHash[:])
	copy(buf[98:130], h.backendHash[:])
	_, err := w.Write(buf[:])
	return err
}

func readHello(r io.Reader) (hello, error) {
	var buf [130]byte
	var h hello
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return h, err
	}
	h.version = buf[0]
	h.partyIndex = buf[1]
	copy(h.keyID[:], buf[2:34])
	copy(h.payloadHash[:], buf[34:66])
	copy(h.kernelHash[:], buf[66:98])
	copy(h.backendHash[:], buf[98:130])
	return h, nil
}

func decodeCircuitOutput(circ *circuit.Circuit, outputs []*big.Int) ([]byte, error) {
	if len(outputs) != 1 {
		return nil, fmt.Errorf("unexpected output count: %d", len(outputs))
	}
	if len(circ.Outputs) != 1 {
		return nil, fmt.Errorf("unexpected circuit output args: %d", len(circ.Outputs))
	}
	arg := circ.Outputs[0]
	if arg.Type.Type != types.TArray || arg.Type.ElementType == nil ||
		arg.Type.ElementType.Type != types.TUint || arg.Type.ElementType.Bits != 8 {
		return nil, errors.New("unexpected output type")
	}
	count := int(arg.Type.ArraySize)
	out := make([]byte, count)
	value := outputs[0]
	mask := big.NewInt(0xff)
	for i := 0; i < count; i++ {
		tmp := new(big.Int).Rsh(new(big.Int).Set(value), uint(i*8))
		tmp.And(tmp, mask)
		out[i] = byte(tmp.Uint64())
	}
	return out, nil
}
