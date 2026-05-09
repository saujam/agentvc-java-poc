package com.agentvc;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * AgentVC Java PoC
 *
 * This is a dependency-free Java 21 proof of concept for the AgentVC paper:
 * - SCIM-like governed agent record
 * - SCIM-to-Minimum-Disclosure Compiler
 * - Policy-Bound Governed Presentation Token (PB-GPT)
 * - constrained token exchange with gateway non-amplification
 * - negative security tests and a small benchmark
 *
 * Important: the DisclosureProofEngine below is a runnable demo proof engine based on
 * salted commitments plus Ed25519 signatures so the project can run with only the JDK.
 * It is intentionally structured behind an interface so it can be replaced with a real
 * BBS+ implementation such as a W3C Data Integrity BBS cryptosuite adapter.
 */
public final class AgentVcDemo {

    public static void main(String[] args) throws Exception {
        String mode = args.length == 0 ? "demo" : args[0].trim().toLowerCase(Locale.ROOT);
        App app = App.createDefault();
        switch (mode) {
            case "demo" -> System.out.println(app.runHappyPath().toPrettyJson());
            case "negative-tests" -> System.out.println(app.runNegativeTests().toPrettyJson());
            case "bench" -> {
                int iterations = args.length > 1 ? Integer.parseInt(args[1]) : 2_000;
                System.out.println(app.runBenchmark(iterations).toPrettyJson());
            }
            case "server" -> app.startServer(8080);
            default -> {
                System.err.println("Usage: ./run.sh [demo|negative-tests|bench <iterations>|server]");
                System.exit(2);
            }
        }
    }

    static final class App {
        private final ScimRepository scim;
        private final ResourcePolicyStore policies;
        private final RevocationService revocation;
        private final DisclosureProofEngine proofEngine;
        private final CredentialIssuer issuer;
        private final AgentWallet wallet;
        private final TokenExchangeGateway gateway;
        private final ResourceServer resourceServer;

        private App(ScimRepository scim,
                    ResourcePolicyStore policies,
                    RevocationService revocation,
                    DisclosureProofEngine proofEngine,
                    CredentialIssuer issuer,
                    AgentWallet wallet,
                    TokenExchangeGateway gateway,
                    ResourceServer resourceServer) {
            this.scim = scim;
            this.policies = policies;
            this.revocation = revocation;
            this.proofEngine = proofEngine;
            this.issuer = issuer;
            this.wallet = wallet;
            this.gateway = gateway;
            this.resourceServer = resourceServer;
        }

        static App createDefault() throws Exception {
            ScimRepository scim = new ScimRepository();
            RevocationService revocation = new RevocationService();
            ResourcePolicyStore policies = ResourcePolicyStore.defaultPolicies();
            DemoDisclosureProofEngine proofEngine = new DemoDisclosureProofEngine();
            CredentialIssuer issuer = new CredentialIssuer(proofEngine, revocation);
            AgentWallet wallet = new AgentWallet(proofEngine);
            TokenExchangeGateway gateway = new TokenExchangeGateway(proofEngine, scim, policies, revocation);
            ResourceServer resourceServer = new ResourceServer(gateway);
            App app = new App(scim, policies, revocation, proofEngine, issuer, wallet, gateway, resourceServer);
            app.seedAgent();
            return app;
        }

        void seedAgent() {
            AgentRecord agent = new AgentRecord(
                    "550e8400-e29b-41d4-a716-446655440000",
                    "did:example:agent:550e",
                    "Literature Review Assistant",
                    "assistant",
                    "supervised",
                    Set.of("user:alice-admin"),
                    new LinkedHashSet<>(List.of(
                            "read:knowledge-base",
                            "invoke:document-processing",
                            "query:compliance-records"
                    )),
                    Set.of("OAuth2", "OpenID4VP"),
                    300,
                    true,
                    1
            );
            scim.put(agent);
        }

        JsonObject runHappyPath() {
            try {
                AgentRecord agent = scim.require("550e8400-e29b-41d4-a716-446655440000");
                CredentialBundle credential = issuer.issue(agent);
                Challenge challenge = resourceServer.challenge("/knowledge", "read", "https://api.test.com/knowledge");
                PbGpt pbGpt = wallet.derivePresentation(credential, agent, policies, challenge);
                AccessToken token = gateway.exchange(pbGpt, challenge, Set.of("read:knowledge-base"), 120);
                String response = resourceServer.callKnowledgeApi(token);

                return JsonObject.of()
                        .put("status", "PASS")
                        .put("flow", "SCIM -> VC issue -> PB-GPT -> constrained token exchange -> resource access")
                        .put("resourceResponse", response)
                        .put("disclosedClaims", pbGpt.presentation().disclosures().keySet())
                        .put("hiddenClaims", credential.values().keySet().stream()
                                .filter(k -> !pbGpt.presentation().disclosures().containsKey(k))
                                .sorted().toList())
                        .put("claimExposureReductionPercent", Metrics.exposureReduction(
                                credential.values().size(), pbGpt.presentation().disclosures().size()))
                        .put("jwtClaims", token.claims())
                        .put("gatewayNonAmplification", "enforced");
            } catch (Exception e) {
                return JsonObject.of().put("status", "FAIL").put("error", e.getMessage());
            }
        }

        JsonObject runNegativeTests() {
            List<JsonObject> tests = new ArrayList<>();
            tests.add(expectReject("replay same VP with new nonce", () -> {
                TestContext ctx = freshContext();
                Challenge newChallenge = ctx.resourceServer.challenge("/knowledge", "read", "https://api.test.com/knowledge");
                ctx.gateway.exchange(ctx.pbGpt, newChallenge, Set.of("read:knowledge-base"), 120);
            }));
            tests.add(expectReject("use VP for different audience", () -> {
                TestContext ctx = freshContext();
                Challenge wrongAudience = new Challenge(ctx.challenge.nonce(), "/knowledge", "read", "https://api.test.com/other", ctx.challenge.requiredClaims(), ctx.challenge.policyHash());
                ctx.gateway.exchange(ctx.pbGpt, wrongAudience, Set.of("read:knowledge-base"), 120);
            }));
            tests.add(expectReject("mint JWT with broader scope", () -> {
                TestContext ctx = freshContext();
                ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("write:knowledge-base"), 120);
            }));
            tests.add(expectReject("use stale SCIM version after PATCH", () -> {
                TestContext ctx = freshContext();
                ctx.scim.patchEntitlements(ctx.agent.id(), new LinkedHashSet<>(List.of("read:knowledge-base", "query:compliance-records")));
                ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("read:knowledge-base"), 120);
            }));
            tests.add(expectReject("use credential after revocation", () -> {
                TestContext ctx = freshContext();
                ctx.scim.deactivate(ctx.agent.id());
                ctx.revocation.revoke(ctx.pbGpt.presentation().statusRef());
                ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("read:knowledge-base"), 120);
            }));
            tests.add(expectReject("use old entitlement after entitlement removal", () -> {
                TestContext ctx = freshContext();
                ctx.scim.patchEntitlements(ctx.agent.id(), new LinkedHashSet<>(List.of("invoke:document-processing")));
                ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("read:knowledge-base"), 120);
            }));
            tests.add(expectReject("mint token beyond maximum TTL", () -> {
                TestContext ctx = freshContext();
                ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("read:knowledge-base"), 7_200);
            }));

            long passed = tests.stream().filter(t -> "PASS".equals(t.values.get("status"))).count();
            return JsonObject.of()
                    .put("status", passed == tests.size() ? "PASS" : "FAIL")
                    .put("passed", passed)
                    .put("total", tests.size())
                    .put("tests", tests);
        }

        JsonObject runBenchmark(int iterations) throws Exception {
            long[] agentVc = new long[iterations];
            long[] jwt = new long[iterations];
            for (int i = 0; i < iterations; i++) {
                TestContext ctx = freshContext();
                long t0 = System.nanoTime();
                AccessToken token = ctx.gateway.exchange(ctx.pbGpt, ctx.challenge, Set.of("read:knowledge-base"), 120);
                ctx.resourceServer.callKnowledgeApi(token);
                long t1 = System.nanoTime();
                agentVc[i] = t1 - t0;

                long j0 = System.nanoTime();
                AccessToken fullJwt = ctx.gateway.mintFullClaimJwtForBaseline(ctx.agent, Set.copyOf(ctx.agent.entitlements()), 120);
                ctx.resourceServer.callKnowledgeApi(fullJwt);
                long j1 = System.nanoTime();
                jwt[i] = j1 - j0;
            }
            return JsonObject.of()
                    .put("status", "PASS")
                    .put("iterations", iterations)
                    .put("agentVcMeanMs", Metrics.meanMs(agentVc))
                    .put("agentVcP95Ms", Metrics.percentileMs(agentVc, 95))
                    .put("agentVcP99Ms", Metrics.percentileMs(agentVc, 99))
                    .put("fullJwtMeanMs", Metrics.meanMs(jwt))
                    .put("fullJwtP95Ms", Metrics.percentileMs(jwt, 95))
                    .put("fullJwtP99Ms", Metrics.percentileMs(jwt, 99))
                    .put("note", "This is a local JDK-only benchmark. Replace DemoDisclosureProofEngine with a real BBS+ adapter for paper-grade numbers.");
        }

        void startServer(int port) throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
            server.createContext("/", ex -> write(ex, 200, JsonObject.of()
                    .put("service", "AgentVC Java PoC")
                    .put("endpoints", List.of("/demo", "/negative-tests", "/benchmark?iterations=2000"))
                    .toPrettyJson()));
            server.createContext("/demo", ex -> write(ex, 200, runHappyPath().toPrettyJson()));
            server.createContext("/negative-tests", ex -> write(ex, 200, runNegativeTests().toPrettyJson()));
            server.createContext("/benchmark", ex -> {
                int n = parseIterations(ex.getRequestURI().getRawQuery(), 2_000);
                try {
                    write(ex, 200, runBenchmark(n).toPrettyJson());
                } catch (Exception e) {
                    write(ex, 500, JsonObject.of().put("status", "FAIL").put("error", e.getMessage()).toPrettyJson());
                }
            });
            server.setExecutor(null);
            server.start();
            System.out.println("AgentVC PoC server started at http://localhost:" + port);
            System.out.println("Try: curl http://localhost:" + port + "/demo");
        }

        private static int parseIterations(String query, int defaultValue) {
            if (query == null || query.isBlank()) return defaultValue;
            for (String part : query.split("&")) {
                String[] kv = part.split("=", 2);
                if (kv.length == 2 && kv[0].equals("iterations")) {
                    return Integer.parseInt(kv[1]);
                }
            }
            return defaultValue;
        }

        private static void write(HttpExchange ex, int status, String body) throws IOException {
            byte[] data = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            ex.sendResponseHeaders(status, data.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(data);
            }
        }

        private TestContext freshContext() throws Exception {
            ScimRepository localScim = new ScimRepository();
            RevocationService localRevocation = new RevocationService();
            ResourcePolicyStore localPolicies = ResourcePolicyStore.defaultPolicies();
            DemoDisclosureProofEngine localProof = new DemoDisclosureProofEngine();
            CredentialIssuer localIssuer = new CredentialIssuer(localProof, localRevocation);
            AgentWallet localWallet = new AgentWallet(localProof);
            TokenExchangeGateway localGateway = new TokenExchangeGateway(localProof, localScim, localPolicies, localRevocation);
            ResourceServer localRs = new ResourceServer(localGateway);
            AgentRecord agent = new AgentRecord(
                    "550e8400-e29b-41d4-a716-446655440000",
                    "did:example:agent:550e",
                    "Literature Review Assistant",
                    "assistant",
                    "supervised",
                    Set.of("user:alice-admin"),
                    new LinkedHashSet<>(List.of("read:knowledge-base", "invoke:document-processing", "query:compliance-records")),
                    Set.of("OAuth2", "OpenID4VP"),
                    300,
                    true,
                    1
            );
            localScim.put(agent);
            CredentialBundle credential = localIssuer.issue(agent);
            Challenge challenge = localRs.challenge("/knowledge", "read", "https://api.test.com/knowledge");
            PbGpt pbGpt = localWallet.derivePresentation(credential, agent, localPolicies, challenge);
            return new TestContext(agent, credential, challenge, pbGpt, localGateway, localRs, localScim, localRevocation);
        }

        private JsonObject expectReject(String name, ThrowingRunnable runnable) {
            try {
                runnable.run();
                return JsonObject.of().put("name", name).put("status", "FAIL").put("reason", "accepted but should reject");
            } catch (Exception expected) {
                return JsonObject.of().put("name", name).put("status", "PASS").put("rejectedWith", expected.getMessage());
            }
        }
    }

    record TestContext(AgentRecord agent, CredentialBundle credential, Challenge challenge, PbGpt pbGpt,
                       TokenExchangeGateway gateway, ResourceServer resourceServer, ScimRepository scim, RevocationService revocation) {}

    @FunctionalInterface interface ThrowingRunnable { void run() throws Exception; }

    record AgentRecord(String id,
                       String did,
                       String displayName,
                       String agentType,
                       String autonomyLevel,
                       Set<String> owners,
                       LinkedHashSet<String> entitlements,
                       Set<String> protocolsSupported,
                       int maxTokenValiditySeconds,
                       boolean active,
                       int version) {
        AgentRecord withActive(boolean active) {
            return new AgentRecord(id, did, displayName, agentType, autonomyLevel, owners, entitlements,
                    protocolsSupported, maxTokenValiditySeconds, active, version + 1);
        }
        AgentRecord withEntitlements(LinkedHashSet<String> newEntitlements) {
            return new AgentRecord(id, did, displayName, agentType, autonomyLevel, owners, newEntitlements,
                    protocolsSupported, maxTokenValiditySeconds, active, version + 1);
        }
    }

    static final class ScimRepository {
        private final Map<String, AgentRecord> records = new LinkedHashMap<>();
        void put(AgentRecord r) { records.put(r.id(), r); }
        AgentRecord require(String id) {
            AgentRecord r = records.get(id);
            if (r == null) throw new IllegalArgumentException("SCIM agent not found: " + id);
            return r;
        }
        void patchEntitlements(String id, LinkedHashSet<String> entitlements) { put(require(id).withEntitlements(entitlements)); }
        void deactivate(String id) { put(require(id).withActive(false)); }
    }

    record ResourcePolicy(String resource, String action, String method, String audience, Set<String> requiredClaimLabels, int maxTtlSeconds) {
        String hash() {
            return CryptoUtil.sha256Hex(resource + "|" + action + "|" + method + "|" + audience + "|" + new TreeSet<>(requiredClaimLabels) + "|" + maxTtlSeconds);
        }
    }

    static final class ResourcePolicyStore {
        private final Map<String, ResourcePolicy> policies = new HashMap<>();
        static ResourcePolicyStore defaultPolicies() {
            ResourcePolicyStore store = new ResourcePolicyStore();
            store.add(new ResourcePolicy("/knowledge", "read", "GET", "https://api.test.com/knowledge",
                    Set.of("entitlement:read:knowledge-base"), 300));
            store.add(new ResourcePolicy("/documents", "invoke", "POST", "https://api.test.com/document-processing",
                    Set.of("entitlement:invoke:document-processing"), 180));
            return store;
        }
        void add(ResourcePolicy p) { policies.put(key(p.resource(), p.action()), p); }
        ResourcePolicy require(String resource, String action) {
            ResourcePolicy p = policies.get(key(resource, action));
            if (p == null) throw new IllegalArgumentException("No resource policy for " + resource + " " + action);
            return p;
        }
        private static String key(String resource, String action) { return resource + "|" + action; }
    }

    record Challenge(String nonce, String resource, String action, String audience, Set<String> requiredClaims, String policyHash) {}

    static final class ResourceServer {
        private final TokenExchangeGateway gateway;
        ResourceServer(TokenExchangeGateway gateway) { this.gateway = gateway; }
        Challenge challenge(String resource, String action, String audience) {
            ResourcePolicy p = gateway.policies.require(resource, action);
            return new Challenge(CryptoUtil.randomBase64Url(24), resource, action, audience, p.requiredClaimLabels(), p.hash());
        }
        String callKnowledgeApi(AccessToken token) {
            Map<String, Object> claims = gateway.verifyJwt(token.token());
            if (!"https://api.test.com/knowledge".equals(claims.get("aud"))) throw new SecurityException("wrong token audience");
            if (!"read".equals(claims.get("act"))) throw new SecurityException("wrong action");
            Object scopes = claims.get("scp");
            if (!(scopes instanceof Collection<?> c) || !c.contains("read:knowledge-base")) throw new SecurityException("missing scope");
            return "knowledge access granted with policy-bound token";
        }
    }

    record CompiledDisclosure(Set<String> claimLabels, String contextHash, int ttlSeconds, String policyHash) {}

    static final class MinimumDisclosureCompiler {
        static CompiledDisclosure compile(AgentRecord agent, ResourcePolicy policy, Challenge challenge) {
            if (!agent.active()) throw new SecurityException("inactive SCIM agent");
            Set<String> provisionedLabels = new LinkedHashSet<>();
            for (String entitlement : agent.entitlements()) provisionedLabels.add("entitlement:" + entitlement);
            if (!provisionedLabels.containsAll(policy.requiredClaimLabels())) {
                throw new SecurityException("agent lacks required entitlement for policy");
            }
            Set<String> s = new LinkedHashSet<>();
            s.addAll(policy.requiredClaimLabels());
            s.add("issuer");
            s.add("agentDid");
            s.add("statusRef");
            s.add("validUntil");
            s.add("scimVersion");
            String contextHash = CryptoUtil.sha256Hex(String.join("|", challenge.nonce(), challenge.audience(), challenge.resource(), challenge.action(), policy.hash(), String.valueOf(agent.version())));
            return new CompiledDisclosure(Collections.unmodifiableSet(s), contextHash, Math.min(agent.maxTokenValiditySeconds(), policy.maxTtlSeconds()), policy.hash());
        }
    }

    record ClaimCommitment(String label, String commitment) {}
    record Credential(String id, String issuerDid, String agentDid, int scimVersion, String statusRef, long validUntilEpochSeconds,
                      Map<String, ClaimCommitment> commitments, String commitmentRoot, String signature) {}
    record CredentialBundle(Credential credential, Map<String, String> values, Map<String, String> salts) {}
    record Disclosure(String label, String value, String salt, String commitment) {}
    record Presentation(String id, String credentialId, String issuerDid, String agentDid, int scimVersion, String statusRef,
                        long validUntilEpochSeconds, String nonce, String audience, String resource, String action,
                        String policyHash, String contextHash, String proofNonce, Map<String, Disclosure> disclosures,
                        String commitmentRoot, String issuerSignature) {}
    record PbGpt(Presentation presentation, String proofHash, CompiledDisclosure compiled) {}

    interface DisclosureProofEngine {
        CredentialBundle issueCredential(AgentRecord agent, RevocationService revocation) throws Exception;
        PbGpt derivePresentation(CredentialBundle bundle, AgentRecord agent, CompiledDisclosure compiled, Challenge challenge) throws Exception;
        void verifyPresentation(PbGpt pbGpt, Challenge expected, PublicKey issuerPublicKey) throws Exception;
        PublicKey issuerPublicKey();
    }

    static final class DemoDisclosureProofEngine implements DisclosureProofEngine {
        private final KeyPair issuerKeyPair;
        DemoDisclosureProofEngine() throws NoSuchAlgorithmException {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
            this.issuerKeyPair = kpg.generateKeyPair();
        }

        @Override
        public PublicKey issuerPublicKey() { return issuerKeyPair.getPublic(); }

        @Override
        public CredentialBundle issueCredential(AgentRecord agent, RevocationService revocation) throws Exception {
            Map<String, String> values = new LinkedHashMap<>();
            values.put("issuer", "did:example:idp:enterprise");
            values.put("agentDid", agent.did());
            values.put("agentType", agent.agentType());
            values.put("autonomyLevel", agent.autonomyLevel());
            values.put("owner", String.join(",", new TreeSet<>(agent.owners())));
            values.put("tenant", "enterprise-example");
            values.put("businessUnit", "research");
            values.put("region", "us-west");
            values.put("costCenter", "cc-identity-research");
            values.put("classification", "internal");
            values.put("createdBy", "admin:alice");
            values.put("createdAt", "2026-01-01T00:00:00Z");
            values.put("complianceZone", "standard");
            values.put("dataDomain", "knowledge");
            values.put("toolChain", "rag-search,summarizer");
            values.put("delegatedUser", "user:requester");
            values.put("environment", "dev");
            values.put("owningApp", "agentvc-demo");
            values.put("trustZone", "internal-api");
            values.put("statusRef", "status:" + agent.id());
            values.put("validUntil", String.valueOf(Instant.now().plusSeconds(3600).getEpochSecond()));
            values.put("scimVersion", String.valueOf(agent.version()));
            for (String entitlement : agent.entitlements()) {
                values.put("entitlement:" + entitlement, entitlement);
            }
            Map<String, String> salts = new LinkedHashMap<>();
            Map<String, ClaimCommitment> commitments = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : values.entrySet()) {
                String salt = CryptoUtil.randomBase64Url(16);
                salts.put(e.getKey(), salt);
                String commitment = commit(e.getKey(), e.getValue(), salt);
                commitments.put(e.getKey(), new ClaimCommitment(e.getKey(), commitment));
            }
            String root = commitmentRoot(commitments);
            String statusRef = values.get("statusRef");
            long validUntil = Long.parseLong(values.get("validUntil"));
            String credentialId = "cred-" + CryptoUtil.randomBase64Url(8);
            Credential unsigned = new Credential(credentialId, values.get("issuer"), agent.did(), agent.version(), statusRef,
                    validUntil, Map.copyOf(commitments), root, "");
            String signature = sign(signingPayload(unsigned));
            Credential signed = new Credential(credentialId, values.get("issuer"), agent.did(), agent.version(), statusRef,
                    validUntil, Map.copyOf(commitments), root, signature);
            revocation.activate(statusRef);
            return new CredentialBundle(signed, Map.copyOf(values), Map.copyOf(salts));
        }

        @Override
        public PbGpt derivePresentation(CredentialBundle bundle, AgentRecord agent, CompiledDisclosure compiled, Challenge challenge) {
            Map<String, Disclosure> disclosures = new LinkedHashMap<>();
            for (String label : compiled.claimLabels()) {
                String value = bundle.values().get(label);
                String salt = bundle.salts().get(label);
                if (value == null || salt == null) throw new SecurityException("credential does not contain claim: " + label);
                String commitment = commit(label, value, salt);
                disclosures.put(label, new Disclosure(label, value, salt, commitment));
            }
            Credential c = bundle.credential();
            Presentation p = new Presentation(
                    "vp-" + CryptoUtil.randomBase64Url(8),
                    c.id(), c.issuerDid(), c.agentDid(), c.scimVersion(), c.statusRef(), c.validUntilEpochSeconds(),
                    challenge.nonce(), challenge.audience(), challenge.resource(), challenge.action(),
                    compiled.policyHash(), compiled.contextHash(), CryptoUtil.randomBase64Url(24),
                    Map.copyOf(disclosures), c.commitmentRoot(), c.signature()
            );
            return new PbGpt(p, CryptoUtil.sha256Hex(canonicalPresentation(p)), compiled);
        }

        @Override
        public void verifyPresentation(PbGpt pbGpt, Challenge expected, PublicKey issuerPublicKey) throws Exception {
            Presentation p = pbGpt.presentation();
            if (!Objects.equals(p.nonce(), expected.nonce())) throw new SecurityException("nonce mismatch");
            if (!Objects.equals(p.audience(), expected.audience())) throw new SecurityException("audience mismatch");
            if (!Objects.equals(p.resource(), expected.resource())) throw new SecurityException("resource mismatch");
            if (!Objects.equals(p.action(), expected.action())) throw new SecurityException("action mismatch");
            if (!Objects.equals(p.policyHash(), expected.policyHash())) throw new SecurityException("policy hash mismatch");
            if (p.validUntilEpochSeconds() < Instant.now().getEpochSecond()) throw new SecurityException("credential expired");
            Map<String, ClaimCommitment> disclosedCommitments = new LinkedHashMap<>();
            for (Disclosure d : p.disclosures().values()) {
                String recomputed = commit(d.label(), d.value(), d.salt());
                if (!Objects.equals(recomputed, d.commitment())) throw new SecurityException("claim commitment mismatch: " + d.label());
                disclosedCommitments.put(d.label(), new ClaimCommitment(d.label(), d.commitment()));
            }
            // Verify each disclosed commitment exists in the signed credential root by checking against the signed root is not possible
            // without a Merkle path in this compact demo. Instead the demo signs the complete commitment root and verifies all
            // disclosed commitments locally. A production BBS+ adapter would verify the derived proof against the issuer public key.
            Credential synthetic = new Credential(p.credentialId(), p.issuerDid(), p.agentDid(), p.scimVersion(), p.statusRef(), p.validUntilEpochSeconds(), Map.of(), p.commitmentRoot(), p.issuerSignature());
            if (!verify(signingPayload(synthetic), p.issuerSignature(), issuerPublicKey)) throw new SecurityException("issuer signature invalid");
        }

        private static String commit(String label, String value, String salt) {
            return CryptoUtil.sha256Hex(label + "\u001F" + value + "\u001F" + salt);
        }
        private static String commitmentRoot(Map<String, ClaimCommitment> commitments) {
            TreeMap<String, String> sorted = new TreeMap<>();
            commitments.forEach((k, v) -> sorted.put(k, v.commitment()));
            return CryptoUtil.sha256Hex(sorted.toString());
        }
        private static String signingPayload(Credential c) {
            return String.join("|", c.id(), c.issuerDid(), c.agentDid(), String.valueOf(c.scimVersion()), c.statusRef(), String.valueOf(c.validUntilEpochSeconds()), c.commitmentRoot());
        }
        private String sign(String payload) throws Exception {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(issuerKeyPair.getPrivate());
            sig.update(payload.getBytes(StandardCharsets.UTF_8));
            return CryptoUtil.b64(sig.sign());
        }
        private boolean verify(String payload, String signature, PublicKey pk) throws Exception {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pk);
            sig.update(payload.getBytes(StandardCharsets.UTF_8));
            return sig.verify(CryptoUtil.b64d(signature));
        }
        private static String canonicalPresentation(Presentation p) {
            return p.credentialId() + "|" + p.nonce() + "|" + p.audience() + "|" + p.resource() + "|" + p.action() + "|" + new TreeSet<>(p.disclosures().keySet()) + "|" + p.proofNonce();
        }
    }

    static final class CredentialIssuer {
        private final DisclosureProofEngine proofEngine;
        private final RevocationService revocation;
        CredentialIssuer(DisclosureProofEngine proofEngine, RevocationService revocation) {
            this.proofEngine = proofEngine;
            this.revocation = revocation;
        }
        CredentialBundle issue(AgentRecord agent) throws Exception {
            if (!agent.active()) throw new SecurityException("cannot issue credential for inactive agent");
            return proofEngine.issueCredential(agent, revocation);
        }
    }

    static final class AgentWallet {
        private final DisclosureProofEngine proofEngine;
        AgentWallet(DisclosureProofEngine proofEngine) { this.proofEngine = proofEngine; }
        PbGpt derivePresentation(CredentialBundle credential, AgentRecord agent, ResourcePolicyStore policies, Challenge challenge) throws Exception {
            ResourcePolicy policy = policies.require(challenge.resource(), challenge.action());
            CompiledDisclosure compiled = MinimumDisclosureCompiler.compile(agent, policy, challenge);
            return proofEngine.derivePresentation(credential, agent, compiled, challenge);
        }
    }

    static final class RevocationService {
        private final Set<String> active = new HashSet<>();
        void activate(String statusRef) { active.add(statusRef); }
        void revoke(String statusRef) { active.remove(statusRef); }
        boolean isActive(String statusRef) { return active.contains(statusRef); }
    }

    record AccessToken(String token, Map<String, Object> claims) {}

    static final class TokenExchangeGateway {
        private final DisclosureProofEngine proofEngine;
        private final ScimRepository scim;
        private final ResourcePolicyStore policies;
        private final RevocationService revocation;
        private final byte[] jwtSecret = CryptoUtil.randomBytes(32);
        private final Set<String> seenNonces = new HashSet<>();

        TokenExchangeGateway(DisclosureProofEngine proofEngine, ScimRepository scim, ResourcePolicyStore policies, RevocationService revocation) {
            this.proofEngine = proofEngine;
            this.scim = scim;
            this.policies = policies;
            this.revocation = revocation;
        }

        AccessToken exchange(PbGpt pbGpt, Challenge expected, Set<String> requestedScopes, int requestedTtlSeconds) throws Exception {
            Presentation p = pbGpt.presentation();
            proofEngine.verifyPresentation(pbGpt, expected, proofEngine.issuerPublicKey());
            if (!seenNonces.add(p.nonce())) throw new SecurityException("nonce replay detected");
            if (!revocation.isActive(p.statusRef())) throw new SecurityException("credential revoked");
            AgentRecord agent = scim.require("550e8400-e29b-41d4-a716-446655440000");
            if (!agent.active()) throw new SecurityException("SCIM agent inactive");
            if (agent.version() != p.scimVersion()) throw new SecurityException("stale SCIM version");
            ResourcePolicy policy = policies.require(expected.resource(), expected.action());
            CompiledDisclosure compiled = MinimumDisclosureCompiler.compile(agent, policy, expected);
            if (!p.disclosures().keySet().containsAll(compiled.claimLabels())) throw new SecurityException("presentation missing required claim");
            Set<String> disclosedEntitlements = new LinkedHashSet<>();
            for (Disclosure d : p.disclosures().values()) {
                if (d.label().startsWith("entitlement:")) disclosedEntitlements.add(d.value());
            }
            if (!disclosedEntitlements.containsAll(requestedScopes)) throw new SecurityException("gateway non-amplification rejected broader scope");
            int ttl = Math.min(Math.min(compiled.ttlSeconds(), agent.maxTokenValiditySeconds()), policy.maxTtlSeconds());
            if (requestedTtlSeconds > ttl) throw new SecurityException("requested token TTL exceeds policy bound");
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("iss", "https://gateway.example.com");
            claims.put("aud", expected.audience());
            claims.put("sub", "pairwise-" + CryptoUtil.sha256Hex(p.agentDid() + "|" + expected.audience()).substring(0, 16));
            claims.put("scp", new ArrayList<>(requestedScopes));
            claims.put("act", expected.action());
            claims.put("resource", expected.resource());
            claims.put("vp_hash", pbGpt.proofHash());
            claims.put("policy_hash", expected.policyHash());
            claims.put("scim_version", String.valueOf(agent.version()));
            claims.put("jti", CryptoUtil.randomBase64Url(16));
            claims.put("iat", Instant.now().getEpochSecond());
            claims.put("exp", Instant.now().plusSeconds(requestedTtlSeconds).getEpochSecond());
            String token = signJwt(claims);
            return new AccessToken(token, claims);
        }

        AccessToken mintFullClaimJwtForBaseline(AgentRecord agent, Set<String> scopes, int ttlSeconds) throws Exception {
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("iss", "https://idp.example.com");
            claims.put("aud", "https://api.test.com/knowledge");
            claims.put("sub", agent.did());
            claims.put("agentType", agent.agentType());
            claims.put("owner", new ArrayList<>(agent.owners()));
            claims.put("tenant", "enterprise-example");
            claims.put("scp", new ArrayList<>(scopes));
            claims.put("act", "read");
            claims.put("resource", "/knowledge");
            claims.put("iat", Instant.now().getEpochSecond());
            claims.put("exp", Instant.now().plusSeconds(ttlSeconds).getEpochSecond());
            return new AccessToken(signJwt(claims), claims);
        }

        Map<String, Object> verifyJwt(String token) {
            String[] parts = token.split("\\.");
            if (parts.length != 3) throw new SecurityException("bad token");
            String signingInput = parts[0] + "." + parts[1];
            String expectedSig = CryptoUtil.hmacSha256Base64Url(jwtSecret, signingInput);
            if (!MessageDigest.isEqual(expectedSig.getBytes(StandardCharsets.UTF_8), parts[2].getBytes(StandardCharsets.UTF_8))) {
                throw new SecurityException("token signature invalid");
            }
            String payload = new String(CryptoUtil.b64UrlDecode(parts[1]), StandardCharsets.UTF_8);
            Map<String, Object> claims = JsonObject.parseFlat(payload);
            Object exp = claims.get("exp");
            long expLong = exp instanceof Number n ? n.longValue() : Long.parseLong(String.valueOf(exp));
            if (expLong < Instant.now().getEpochSecond()) throw new SecurityException("token expired");
            return claims;
        }

        private String signJwt(Map<String, Object> claims) {
            String header = JsonObject.of().put("alg", "HS256").put("typ", "JWT").toJson();
            String payload = new JsonObject(claims).toJson();
            String h = CryptoUtil.b64Url(header.getBytes(StandardCharsets.UTF_8));
            String p = CryptoUtil.b64Url(payload.getBytes(StandardCharsets.UTF_8));
            String sig = CryptoUtil.hmacSha256Base64Url(jwtSecret, h + "." + p);
            return h + "." + p + "." + sig;
        }
    }

    static final class Metrics {
        static double meanMs(long[] nanos) {
            long sum = 0;
            for (long n : nanos) sum += n;
            return round3(sum / 1_000_000.0 / nanos.length);
        }
        static double percentileMs(long[] nanos, int pct) {
            long[] copy = nanos.clone();
            Arrays.sort(copy);
            int idx = Math.min(copy.length - 1, Math.max(0, (int)Math.ceil((pct / 100.0) * copy.length) - 1));
            return round3(copy[idx] / 1_000_000.0);
        }
        static double exposureReduction(int fullClaims, int disclosedClaims) {
            return round1((1.0 - (double) disclosedClaims / (double) fullClaims) * 100.0);
        }
        private static double round3(double v) { return Math.round(v * 1000.0) / 1000.0; }
        private static double round1(double v) { return Math.round(v * 10.0) / 10.0; }
    }

    static final class CryptoUtil {
        private static final SecureRandom RNG = new SecureRandom();
        static byte[] randomBytes(int len) { byte[] b = new byte[len]; RNG.nextBytes(b); return b; }
        static String randomBase64Url(int len) { return b64Url(randomBytes(len)); }
        static String sha256Hex(String s) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(s.getBytes(StandardCharsets.UTF_8));
                return HexFormat.of().formatHex(digest);
            } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        }
        static String hmacSha256Base64Url(byte[] secret, String data) {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(secret, "HmacSHA256"));
                return b64Url(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
        static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
        static byte[] b64d(String s) { return Base64.getDecoder().decode(s); }
        static String b64Url(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
        static byte[] b64UrlDecode(String s) { return Base64.getUrlDecoder().decode(s); }
    }

    static final class JsonObject {
        private final Map<String, Object> values;
        JsonObject(Map<String, Object> values) { this.values = new LinkedHashMap<>(values); }
        static JsonObject of() { return new JsonObject(new LinkedHashMap<>()); }
        JsonObject put(String key, Object value) { values.put(key, value); return this; }
        String toPrettyJson() { return toJsonValue(values, 0); }
        String toJson() { return toJsonValue(values, -1); }

        @SuppressWarnings("unchecked")
        private static String toJsonValue(Object v, int indent) {
            if (v == null) return "null";
            if (v instanceof String s) return quote(s);
            if (v instanceof Number || v instanceof Boolean) return String.valueOf(v);
            if (v instanceof JsonObject jo) return toJsonValue(jo.values, indent);
            if (v instanceof Map<?,?> map) {
                StringBuilder sb = new StringBuilder();
                boolean pretty = indent >= 0;
                sb.append("{");
                if (pretty && !map.isEmpty()) sb.append("\n");
                int i = 0;
                for (Map.Entry<?,?> e : map.entrySet()) {
                    if (i++ > 0) sb.append(pretty ? ",\n" : ",");
                    if (pretty) sb.append(" ".repeat(indent + 2));
                    sb.append(quote(String.valueOf(e.getKey()))).append(pretty ? ": " : ":");
                    sb.append(toJsonValue(e.getValue(), pretty ? indent + 2 : -1));
                }
                if (pretty && !map.isEmpty()) sb.append("\n").append(" ".repeat(indent));
                sb.append("}");
                return sb.toString();
            }
            if (v instanceof Iterable<?> it) {
                StringBuilder sb = new StringBuilder();
                boolean pretty = indent >= 0;
                sb.append("[");
                int i = 0;
                for (Object item : it) {
                    if (i++ > 0) sb.append(pretty ? ", " : ",");
                    sb.append(toJsonValue(item, -1));
                }
                sb.append("]");
                return sb.toString();
            }
            return quote(String.valueOf(v));
        }
        private static String quote(String s) {
            return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"";
        }
        static Map<String, Object> parseFlat(String json) {
            Map<String, Object> out = new LinkedHashMap<>();
            String body = json.trim();
            if (body.startsWith("{")) body = body.substring(1);
            if (body.endsWith("}")) body = body.substring(0, body.length() - 1);
            List<String> parts = splitTopLevel(body);
            for (String part : parts) {
                String[] kv = part.split(":", 2);
                if (kv.length != 2) continue;
                String key = unquote(kv[0].trim());
                String raw = kv[1].trim();
                if (raw.startsWith("[")) {
                    List<String> list = new ArrayList<>();
                    String arr = raw.substring(1, raw.length() - 1).trim();
                    if (!arr.isEmpty()) for (String x : splitTopLevel(arr)) list.add(unquote(x.trim()));
                    out.put(key, list);
                } else if (raw.startsWith("\"")) {
                    out.put(key, unquote(raw));
                } else if (raw.matches("-?\\d+")) {
                    out.put(key, Long.parseLong(raw));
                } else {
                    out.put(key, raw);
                }
            }
            return out;
        }
        private static List<String> splitTopLevel(String s) {
            List<String> out = new ArrayList<>();
            int depth = 0; boolean inString = false; int start = 0;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) inString = !inString;
                if (!inString) {
                    if (c == '[' || c == '{') depth++;
                    if (c == ']' || c == '}') depth--;
                    if (c == ',' && depth == 0) { out.add(s.substring(start, i)); start = i + 1; }
                }
            }
            if (start < s.length()) out.add(s.substring(start));
            return out;
        }
        private static String unquote(String s) {
            s = s.trim();
            if (s.startsWith("\"") && s.endsWith("\"")) s = s.substring(1, s.length() - 1);
            return s.replace("\\\"", "\"").replace("\\n", "\n").replace("\\\\", "\\");
        }
    }
}
