import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Signature des fichiers publiés pour Sentinelle-J. Java 17 ou plus, sans
 * dépendance : le JDK livré avec Android Studio suffit. À lancer depuis la
 * racine du projet (ou depuis le dépôt miroir pour « listes build »).
 *
 * Règles anti-arnaque (signées à la main, clé sur le PC) :
 *   java tools/SignRules.java genkey
 *   java tools/SignRules.java sign tools/regles/regles.txt regles-signees.txt
 *   java tools/SignRules.java verify regles-signees.txt
 *
 * Miroir signé des listes (signé par le service d'intégration, clé à part) :
 *   java tools/SignRules.java listes genkey
 *       Clé publique ajoutée à app/src/main/assets/lists_keys.txt ; le contenu
 *       du .pem devient le secret SENTINELLE_LISTS_KEY du dépôt miroir.
 *   java SignRules.java listes build <dossier>
 *       Recopie les listes à leur source sans les modifier, les contrôle et
 *       écrit manifeste.txt signé (taille, SHA-256, date de prise de chacune).
 *       Source injoignable : la copie déjà publiée est reprise, vérifiée, avec
 *       sa date d'origine (l'app signale une copie trop vieille).
 *   java SignRules.java listes verify <dossier>
 *
 * Deux clés distinctes : celle du miroir signe seule depuis GitHub, elle ne
 * doit pas pouvoir publier de règles.
 *
 * Variables :
 *   SENTINELLE_RULES_KEY       chemin de la clé des règles (défaut ~/.sentinelle-j/regles-cle-privee.pem)
 *   SENTINELLE_LISTS_KEY       clé du miroir en texte PEM ; sinon
 *   SENTINELLE_LISTS_KEY_FILE  son chemin (défaut ~/.sentinelle-j/listes-cle-privee.pem)
 *   SENTINELLE_LISTS_KEYS      clés publiques du miroir (défaut : lists_keys.txt du
 *                              dossier courant, sinon celui des assets de l'app)
 *   SENTINELLE_LISTS_PREVIOUS  adresse HTTPS du dossier déjà publié (anti-retour, reprise)
 *   SENTINELLE_EXTRA_CA        intermédiaire GlobalSign d'extranet.arcep.fr (défaut :
 *                              globalsign_gcc_r46_ov_tls_ca_2025.pem du dossier courant,
 *                              sinon celui de res/raw)
 */
public class SignRules {

    static final Path ASSETS = Paths.get("app", "src", "main", "assets");

    public static void main(String[] args) throws Exception {
        try {
            run(args);
        } catch (IOException e) {
            fail(e.getMessage());
        }
    }

    static void run(String[] args) throws Exception {
        if (args.length == 0) usage();
        if (args[0].equals("listes")) {
            if (args.length < 2) usage();
            switch (args[1]) {
                case "genkey" -> genkey(Lists.KEY, Lists.KEYS_ASSET, args.length > 2 && args[2].equals("--force"));
                case "build" -> { if (args.length != 3) usage(); Lists.build(Paths.get(args[2])); }
                case "verify" -> { if (args.length != 3) usage(); Lists.verify(Paths.get(args[2])); }
                default -> usage();
            }
            return;
        }
        switch (args[0]) {
            case "genkey" -> genkey(Rules.KEY, Rules.KEYS_ASSET, args.length > 1 && args[1].equals("--force"));
            case "sign" -> { if (args.length != 3) usage(); Rules.sign(Paths.get(args[1]), Paths.get(args[2])); }
            case "verify" -> { if (args.length != 2) usage(); Rules.verify(Paths.get(args[1])); }
            default -> usage();
        }
    }

    static void usage() {
        System.err.println("Usage : genkey [--force] | sign <source> <sortie> | verify <fichier signé>");
        System.err.println("        listes genkey [--force] | listes build <dossier> | listes verify <dossier>");
        System.exit(2);
    }

    // --- Règles anti-arnaque ---

    static class Rules {
        static final String HEADER = "format=sentinelle-j-regles/1";
        static final Path KEYS_ASSET = ASSETS.resolve("rules_keys.txt");
        static final KeyLocation KEY = new KeyLocation(null, "SENTINELLE_RULES_KEY", "regles-cle-privee.pem",
            "La remplacer rendrait les anciennes versions de l'app incapables de lire les nouvelles règles.");

        static void sign(Path source, Path out) throws Exception {
            String text = Files.readString(source, StandardCharsets.UTF_8).replace("\r\n", "\n");
            List<String> kept = new ArrayList<>();
            for (String line : text.split("\n", -1)) if (!line.trim().startsWith("signature=")) kept.add(line);
            String body = String.join("\n", kept).replaceAll("\n+$", "") + "\n";
            check(body);
            String signed = signBody(body, KEY.privateKey());
            Files.writeString(out, signed, StandardCharsets.UTF_8);
            System.out.println("Fichier signé : " + out + " (" + signed.getBytes(StandardCharsets.UTF_8).length + " octets). À publier tel quel, sans le modifier.");
            verify(out);
        }

        static void verify(Path file) throws Exception {
            verifiedBody(Files.readAllBytes(file), publicKeys(KEYS_ASSET));
            System.out.println("Signature valide.");
        }

        /** Les contrôles de l'app (RulePackFormat) refuseraient de toute façon : autant le dire avant de publier. */
        static void check(String body) {
            String[] lines = body.split("\n");
            int i = 0;
            while (i < lines.length && (lines[i].isBlank() || lines[i].trim().startsWith("#"))) i++;
            if (i == lines.length || !lines[i].trim().equals(HEADER)) fail("Première ligne attendue : " + HEADER);
            boolean version = false;
            for (String raw : lines) {
                String line = raw.trim();
                if (line.startsWith("version=")) {
                    version = line.substring(8).matches("[1-9][0-9]{0,17}");
                    if (!version) fail("Version illisible : " + line + " (nombre entier, par exemple 2026121201)");
                }
                if (line.startsWith("npv=") && !line.substring(4).matches("0[1-59][0-9]{2,4}")) {
                    fail("Série NPV refusée par l'app (0 suivi de 1 à 5 ou 9, 4 à 6 chiffres en tout) : " + line);
                }
                if (line.startsWith("lure=")) {
                    String[] p = line.substring(5).split("\\|", 4);
                    if (p.length != 4) fail("Appât mal formé (poids|raison|reason|motif) : " + line);
                    String unescaped = p[3].replaceAll("\\\\.", "");
                    if (unescaped.contains("*") || unescaped.contains("+") || unescaped.matches(".*\\{[0-9]*,\\}.*")) {
                        fail("Motif refusé par l'app (pas de * ni de +, pas de {n,}) : " + p[3]);
                    }
                }
            }
            if (!version) fail("Ligne version= absente. Augmentez-la à chaque publication, sinon les téléphones ignorent le fichier.");
        }
    }

    // --- Miroir signé des listes ---

    static class Lists {
        static final String HEADER = "format=sentinelle-j-listes/1";
        static final String MANIFEST = "manifeste.txt";
        static final Path KEYS_ASSET = ASSETS.resolve("lists_keys.txt");
        static final KeyLocation KEY = new KeyLocation("SENTINELLE_LISTS_KEY", "SENTINELLE_LISTS_KEY_FILE", "listes-cle-privee.pem",
            "La remplacer couperait les mises à jour des versions déjà installées.");

        static final String CA_NAME = "globalsign_gcc_r46_ov_tls_ca_2025.pem";
        static final Path CA_RAW = Paths.get("app", "src", "main", "res", "raw", CA_NAME);
        /** Intermédiaire GlobalSign (crt.sh n° 21198308241) : ajouté seulement si c'est bien lui. */
        static final String CA_SHA256 = "d160e2de4e56cb10b66c1cb0adcb79cf93c78dcd9db30c2018220262c04063f9";

        static final Set<String> ALLOWED_HOSTS = Set.of(
            "malware-filter.gitlab.io", "malware-filter.pages.dev",
            "hole.cert.pl", "www.ftc.gov",
            "extranet.arcep.fr", "www.data.gouv.fr", "static.data.gouv.fr", "object.files.data.gouv.fr"
        );

        record Source(String name, String path, List<String> urls, long maxBytes, int minLines, Pattern line) {}

        static final Pattern DOMAIN = Pattern.compile("[a-z0-9][a-z0-9.-]{2,252}");
        static final Pattern CSV = Pattern.compile(".*;.*");

        static final List<Source> SOURCES = List.of(
            new Source("phishing", "phishing-filter-domains.txt", List.of(
                "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt",
                "https://malware-filter.pages.dev/phishing-filter-domains.txt"
            ), 25L << 20, 100, DOMAIN),
            new Source("arcep-operateurs", "identifiants_CE.csv", List.of(
                "https://extranet.arcep.fr/uploads/identifiants_CE.csv"
            ), 5L << 20, 50, CSV),
            new Source("arcep-majnum", "MAJNUM.csv", List.of(
                "https://extranet.arcep.fr/uploads/MAJNUM.csv",
                "https://www.data.gouv.fr/fr/datasets/r/90e8bdd0-0f5c-47ac-bd39-5f46463eb806"
            ), 40L << 20, 1000, CSV)
        );

        record Entry(String name, String path, long size, String sha256, long fetchedAt) {
            String line() { return "file=" + name + "|" + path + "|" + size + "|" + sha256 + "|" + fetchedAt; }
        }

        record Manifest(long version, Map<String, Entry> entries) {}

        static List<PublicKey> keys() throws Exception {
            String env = System.getenv("SENTINELLE_LISTS_KEYS");
            Path file = env != null && !env.isBlank() ? Paths.get(env)
                : Files.exists(Paths.get("lists_keys.txt")) ? Paths.get("lists_keys.txt") : KEYS_ASSET;
            return publicKeys(file);
        }

        static void build(Path out) throws Exception {
            PrivateKey key = KEY.privateKey();
            List<PublicKey> keys = keys();
            Files.createDirectories(out);
            HttpClient http = client();

            String previousBase = System.getenv("SENTINELLE_LISTS_PREVIOUS");
            Manifest previous = null;
            if (previousBase != null && !previousBase.isBlank()) {
                if (!previousBase.endsWith("/")) previousBase += "/";
                previous = loadPrevious(http, previousBase, keys);
            }

            long now = Instant.now().getEpochSecond();
            Map<String, Entry> entries = new LinkedHashMap<>();
            for (Source s : SOURCES) {
                byte[] data = null;
                for (String url : s.urls()) {
                    try {
                        data = download(http, url, s.maxBytes(), ALLOWED_HOSTS);
                        check(s, data);
                        break;
                    } catch (Exception e) {
                        System.err.println(s.name() + " : " + url + " : " + e.getMessage());
                        data = null;
                    }
                }
                Entry entry;
                if (data != null) {
                    entry = new Entry(s.name(), s.path(), data.length, sha256(data), now);
                } else {
                    // Source en panne : on reprend la copie publiée, vérifiée, avec sa date d'origine.
                    Entry old = previous == null ? null : previous.entries().get(s.name());
                    if (old == null) fail(s.name() + " : source injoignable et aucune copie publiée à reprendre.");
                    data = download(http, previousBase + old.path(), old.size(), Set.of(URI.create(previousBase).getHost()));
                    if (data.length != old.size() || !sha256(data).equals(old.sha256())) fail(s.name() + " : la copie publiée ne correspond pas à son manifeste.");
                    entry = old;
                    System.err.println(s.name() + " : copie du " + Instant.ofEpochSecond(old.fetchedAt()) + " reprise.");
                }
                Files.write(out.resolve(s.path()), data);
                entries.put(s.name(), entry);
                System.out.println(s.name() + " : " + data.length + " octets, " + entry.sha256());
            }

            for (Derived d : DERIVED) {
                Entry old = previous == null ? null : previous.entries().get(d.name());
                byte[] data = null;
                Entry entry = null;
                if (old == null || now - old.fetchedAt() >= d.refreshAfterS()) {
                    try {
                        data = d.maker().make(http);
                        entry = new Entry(d.name(), d.path(), data.length, sha256(data), now);
                    } catch (Exception e) {
                        System.err.println(d.name() + " : " + e.getMessage());
                    }
                }
                if (entry == null && old != null) {
                    try {
                        data = download(http, previousBase + old.path(), old.size(), Set.of(URI.create(previousBase).getHost()));
                        if (data.length == old.size() && sha256(data).equals(old.sha256())) entry = old;
                    } catch (Exception e) {
                        System.err.println(d.name() + " : copie publiée illisible : " + e.getMessage());
                    }
                }
                // Liste d'appoint : son absence ne doit pas empêcher de publier les listes principales.
                if (entry == null) {
                    System.err.println(d.name() + " : non publiée cette fois.");
                    continue;
                }
                Files.write(out.resolve(d.path()), data);
                entries.put(d.name(), entry);
                System.out.println(d.name() + " : " + (data.length - 8) / 8 + " entrées, " + entry.sha256());
            }

            long version = Math.max(now, previous == null ? 0 : previous.version() + 1);
            StringBuilder body = new StringBuilder(HEADER).append('\n')
                .append("# Copie signée des listes publiques utilisées par Sentinelle-J. Voir LISEZMOI.txt.\n")
                .append("version=").append(version).append('\n');
            for (Entry e : entries.values()) body.append(e.line()).append('\n');
            Files.writeString(out.resolve(MANIFEST), signBody(body.toString(), key), StandardCharsets.UTF_8);
            Files.writeString(out.resolve("LISEZMOI.txt"), README, StandardCharsets.UTF_8);
            verify(out);
        }

        static void verify(Path dir) throws Exception {
            Manifest m = parse(Files.readAllBytes(dir.resolve(MANIFEST)), keys());
            for (Entry e : m.entries().values()) {
                byte[] data = Files.readAllBytes(dir.resolve(e.path()));
                if (data.length != e.size() || !sha256(data).equals(e.sha256())) fail(e.path() + " ne correspond pas au manifeste.");
            }
            System.out.println("Manifeste " + m.version() + " valide, " + m.entries().size() + " fichiers vérifiés.");
        }

        // --- Listes de signalements, réduites à des empreintes ---

        interface Maker { byte[] make(HttpClient http) throws Exception; }

        /** [refreshAfterS] : âge à partir duquel la source est relue ; avant, la copie publiée est reprise. */
        record Derived(String name, String path, long refreshAfterS, Maker maker) {}

        static final List<Derived> DERIVED = List.of(
            new Derived("cert-polska", "cert-polska.bin", 0, Lists::certPolska),
            // Un fichier par jour ouvré : relire quatre semaines toutes les 6 heures serait abusif.
            new Derived("ftc-numeros", "ftc-numeros.bin", 20 * 3600, Lists::ftcNumbers)
        );

        static byte[] certPolska(HttpClient http) throws Exception {
            byte[] raw = download(http, "https://hole.cert.pl/domains/v2/domains.txt", 25L << 20, ALLOWED_HOSTS);
            Set<String> domains = new HashSet<>();
            for (String line : new String(raw, StandardCharsets.UTF_8).split("\n")) {
                String d = line.trim().toLowerCase(Locale.ROOT);
                if (d.indexOf('.') > 0 && !d.contains("..") && DOMAIN.matcher(d).matches()) domains.add(d);
            }
            if (domains.size() < 10_000) throw new IOException(domains.size() + " domaines, au moins 10000 attendus");
            return hashed(domains);
        }

        static final int FTC_DAYS = 28;
        static final int FTC_MIN_FILES = 10;
        /** Mesuré sur 26 fichiers (17/11 au 22/12/2026) : environ 4 000 numéros sur 250 000 signalés. */
        static final int FTC_MIN_REPORTS = 3, FTC_MIN_DAYS = 2, FTC_MIN_PLACES = 3;
        static final Pattern US_NUMBER = Pattern.compile("[2-9][0-9]{2}[2-9][0-9]{6}");

        static byte[] ftcNumbers(HttpClient http) throws Exception {
            FtcTally tally = new FtcTally();
            LocalDate today = LocalDate.now(ZoneOffset.UTC);
            int files = 0;
            for (int back = 0; back < FTC_DAYS; back++) {
                LocalDate day = today.minusDays(back);
                try {
                    byte[] csv = download(http, "https://www.ftc.gov/sites/default/files/DNC_Complaint_Numbers_" + day + ".csv", 20L << 20, ALLOWED_HOSTS);
                    if (tally.add(day.toString(), new String(csv, StandardCharsets.UTF_8))) files++;
                } catch (IOException e) {
                    // Week-ends et jours fériés n'ont pas de fichier.
                    if (!"HTTP 404".equals(e.getMessage())) System.err.println("ftc " + day + " : " + e.getMessage());
                }
                Thread.sleep(500);
            }
            if (files < FTC_MIN_FILES) throw new IOException(files + " fichiers lus, au moins " + FTC_MIN_FILES + " attendus");
            Set<String> kept = tally.kept();
            if (kept.size() < 200) throw new IOException(kept.size() + " numéros retenus, au moins 200 attendus");
            return hashed(kept);
        }

        /**
         * Un numéro n'est retenu que signalé plusieurs fois, sur plusieurs jours et
         * depuis plusieurs villes : ni une plainte isolée ni une personne qui
         * s'acharne ne suffisent à couper la sonnerie de quelqu'un.
         */
        static class FtcTally {
            private static class Seen {
                int reports;
                final Set<String> days = new HashSet<>(), places = new HashSet<>();
            }

            private final Map<String, Seen> numbers = new HashMap<>();

            /** Faux si le fichier n'a pas l'en-tête attendu : mieux vaut s'en passer que lire la mauvaise colonne. */
            boolean add(String day, String csv) {
                String[] lines = csv.split("\r?\n");
                List<String> header = fields(lines[0].replace("\uFEFF", ""));
                int number = header.indexOf("Company_Phone_Number"), city = header.indexOf("Consumer_City"), state = header.indexOf("Consumer_State");
                if (number < 0 || city < 0 || state < 0) {
                    System.err.println("ftc " + day + " : en-tête inconnu");
                    return false;
                }
                for (int i = 1; i < lines.length; i++) {
                    List<String> f = fields(lines[i]);
                    if (f.size() != header.size() || !US_NUMBER.matcher(f.get(number)).matches()) continue;
                    Seen s = numbers.computeIfAbsent("+1" + f.get(number), k -> new Seen());
                    s.reports++;
                    s.days.add(day);
                    String place = (f.get(city) + "|" + f.get(state)).toLowerCase(Locale.ROOT);
                    if (place.length() > 1) s.places.add(place);
                }
                return true;
            }

            Set<String> kept() {
                Set<String> out = new HashSet<>();
                numbers.forEach((n, s) -> {
                    if (s.reports >= FTC_MIN_REPORTS && s.days.size() >= FTC_MIN_DAYS && s.places.size() >= FTC_MIN_PLACES) out.add(n);
                });
                return out;
            }

            static List<String> fields(String line) {
                List<String> out = new ArrayList<>();
                StringBuilder cur = new StringBuilder();
                boolean quoted = false;
                for (int i = 0; i < line.length(); i++) {
                    char c = line.charAt(i);
                    if (c == '"') {
                        if (quoted && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                        else quoted = !quoted;
                    } else if (c == ',' && !quoted) {
                        out.add(cur.toString().trim());
                        cur.setLength(0);
                    } else cur.append(c);
                }
                out.add(cur.toString().trim());
                return out;
            }
        }

        /** Même format que HashedList dans l'app : « SJPF », nombre, empreintes FNV-1a 64 bits triées. */
        static byte[] hashed(Collection<String> entries) {
            long[] h = entries.stream().mapToLong(Lists::fnv1a).sorted().distinct().toArray();
            ByteBuffer out = ByteBuffer.allocate(8 + h.length * 8).putInt(0x534A5046).putInt(h.length);
            for (long v : h) out.putLong(v);
            return out.array();
        }

        static long fnv1a(String s) {
            long h = 0xcbf29ce484222325L;
            for (byte b : s.getBytes(StandardCharsets.UTF_8)) h = (h ^ (b & 0xff)) * 0x100000001b3L;
            return h;
        }

        static void check(Source s, byte[] data) throws IOException {
            int good = 0;
            for (String line : new String(data, StandardCharsets.ISO_8859_1).split("\n")) {
                String t = line.trim().toLowerCase();
                if (t.isEmpty() || t.startsWith("#") || t.startsWith("!")) continue;
                if (s.line().matcher(t).matches()) good++;
            }
            if (good < s.minLines()) throw new IOException(good + " lignes valides, au moins " + s.minLines() + " attendues");
        }

        static Manifest loadPrevious(HttpClient http, String base, List<PublicKey> keys) {
            try {
                return parse(download(http, base + MANIFEST, 16 * 1024, Set.of(URI.create(base).getHost())), keys);
            } catch (Exception e) {
                // Premier passage, ou miroir vide : rien à reprendre.
                System.err.println("Pas de manifeste publié lisible (" + e.getMessage() + ")");
                return null;
            }
        }

        static Manifest parse(byte[] all, List<PublicKey> keys) throws Exception {
            String body = verifiedBody(all, keys);
            long version = 0;
            Map<String, Entry> entries = new LinkedHashMap<>();
            for (String line : body.split("\n")) {
                line = line.trim();
                if (line.startsWith("version=")) version = Long.parseLong(line.substring(8));
                if (line.startsWith("file=")) {
                    String[] p = line.substring(5).split("\\|");
                    if (p.length != 5) throw new IOException("ligne mal formée : " + line);
                    entries.put(p[0], new Entry(p[0], p[1], Long.parseLong(p[2]), p[3], Long.parseLong(p[4])));
                }
            }
            if (version == 0) throw new IOException("version absente");
            return new Manifest(version, entries);
        }

        static byte[] download(HttpClient http, String url, long maxBytes, Set<String> hosts) throws Exception {
            URI uri = URI.create(url);
            for (int hop = 0; hop < 4; hop++) {
                if (!"https".equals(uri.getScheme()) || !hosts.contains(uri.getHost())) throw new IOException("adresse refusée : " + uri);
                HttpResponse<InputStream> r = http.send(
                    HttpRequest.newBuilder(uri).timeout(Duration.ofMinutes(3)).header("User-Agent", "SentinelleJ-miroir").GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
                int code = r.statusCode();
                if (code >= 300 && code < 400) {
                    r.body().close();
                    uri = uri.resolve(r.headers().firstValue("Location").orElseThrow(() -> new IOException("redirection sans destination")));
                    continue;
                }
                try (InputStream in = r.body()) {
                    if (code != 200) throw new IOException("HTTP " + code);
                    byte[] data = in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, maxBytes + 1));
                    if (data.length > maxBytes) throw new IOException("fichier trop volumineux");
                    if (data.length == 0) throw new IOException("fichier vide");
                    return data;
                }
            }
            throw new IOException("trop de redirections");
        }

        /**
         * Certificats du système, plus l'intermédiaire GlobalSign qu'extranet.arcep.fr
         * n'envoie plus depuis le 4 décembre 2026 (même correctif que l'app).
         */
        static HttpClient client() throws Exception {
            TrustManagerFactory sys = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            sys.init((KeyStore) null);
            X509TrustManager system = (X509TrustManager) sys.getTrustManagers()[0];
            X509TrustManager extra = extraTrust();
            X509TrustManager both = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String auth) throws CertificateException { system.checkClientTrusted(chain, auth); }
                public void checkServerTrusted(X509Certificate[] chain, String auth) throws CertificateException {
                    try {
                        system.checkServerTrusted(chain, auth);
                    } catch (CertificateException e) {
                        if (extra == null) throw e;
                        extra.checkServerTrusted(chain, auth);
                    }
                }
                public X509Certificate[] getAcceptedIssuers() { return system.getAcceptedIssuers(); }
            };
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, new TrustManager[]{both}, null);
            return HttpClient.newBuilder().sslContext(ssl).followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(30)).build();
        }

        static X509TrustManager extraTrust() throws Exception {
            String env = System.getenv("SENTINELLE_EXTRA_CA");
            Path pem = env != null && !env.isBlank() ? Paths.get(env) : Files.exists(Paths.get(CA_NAME)) ? Paths.get(CA_NAME) : CA_RAW;
            if (!Files.exists(pem)) {
                System.err.println("Intermédiaire GlobalSign absent (" + pem + ") : extranet.arcep.fr risque d'échouer.");
                return null;
            }
            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(Files.readAllBytes(pem)));
            if (!sha256(cert.getEncoded()).equals(CA_SHA256)) fail("Le certificat " + pem + " n'est pas l'intermédiaire GlobalSign attendu.");
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setCertificateEntry("globalsign-gcc-r46-ov-2025", cert);
            TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            f.init(ks);
            return (X509TrustManager) f.getTrustManagers()[0];
        }

        static final String README = """
            Copie signée des listes publiques utilisées par l'application Sentinelle-J.
            Les .txt et .csv sont recopiés sans modification ; manifeste.txt donne la taille,
            l'empreinte SHA-256 et la date de prise de chacun, signé par l'éditeur de l'app.

            phishing-filter-domains.txt
              Phishing URL Blocklist (malware-filter, https://gitlab.com/malware-filter),
              compilée à partir d'OpenPhish, IPThreat et PhishTank.
              Licence CC BY-SA 4.0 : https://creativecommons.org/licenses/by-sa/4.0/
              Cette copie est diffusée sous la même licence.

            identifiants_CE.csv, MAJNUM.csv
              Source : Arcep, open data de la numérotation (https://extranet.arcep.fr/),
              Licence Ouverte / Open Licence 2.0. Fichiers non modifiés ; la date de
              prise figure dans manifeste.txt.

            cert-polska.bin
              Empreintes calculées à partir de la Lista Ostrzeżeń du CERT Polska
              (https://cert.pl/lista-ostrzezen/), libre d'usage et sans garantie.
              Ni NASK ni le CERT Polska ne sont associés à cette copie.

            ftc-numeros.bin
              Empreintes des numéros signalés plusieurs fois à la Federal Trade Commission
              (Do Not Call Reported Calls Data, domaine public). Signalements non vérifiés.
              La FTC n'est pas associée à cette copie.
            """;
    }

    // --- Commun : clés et signature ---

    /** Où trouver une clé privée : texte PEM dans [pemEnv], sinon fichier [pathEnv], sinon ~/.sentinelle-j/[fileName]. */
    record KeyLocation(String pemEnv, String pathEnv, String fileName, String replaceWarning) {
        Path path() {
            String env = System.getenv(pathEnv);
            if (env != null && !env.isBlank()) return Paths.get(env);
            return Paths.get(System.getProperty("user.home"), ".sentinelle-j", fileName);
        }

        PrivateKey privateKey() throws Exception {
            String pem = pemEnv == null ? null : System.getenv(pemEnv);
            if (pem == null || pem.isBlank()) {
                Path p = path();
                if (!Files.exists(p)) fail("Clé privée introuvable : " + p + " (commande genkey)");
                pem = Files.readString(p);
            }
            byte[] der = Base64.getDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", ""));
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
        }
    }

    static void genkey(KeyLocation key, Path keysAsset, boolean force) throws Exception {
        Path priv = key.path();
        if (Files.exists(priv) && !force) fail("Une clé privée existe déjà : " + priv + "\n" + key.replaceWarning() + " --force pour le faire quand même.");
        if (!Files.exists(keysAsset)) fail("Lancez la commande depuis la racine du projet (" + keysAsset + " introuvable).");
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();

        Files.createDirectories(priv.getParent());
        String pem = "-----BEGIN PRIVATE KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(kp.getPrivate().getEncoded())
            + "\n-----END PRIVATE KEY-----\n";
        writeOwnerOnly(priv, pem);
        String pub = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        Files.writeString(keysAsset, pub + "\n", StandardOpenOption.APPEND);

        System.out.println("Clé privée : " + priv);
        System.out.println("  À sauvegarder hors du projet (clé USB, gestionnaire de mots de passe). Ne jamais la publier.");
        if (key.pemEnv() != null) System.out.println("  Son contenu (lignes BEGIN/END comprises) devient le secret " + key.pemEnv() + " du dépôt miroir.");
        System.out.println("Clé publique ajoutée à " + keysAsset + " :");
        System.out.println("  " + pub);
    }

    static List<PublicKey> publicKeys(Path file) throws Exception {
        if (!Files.exists(file)) fail("Clés publiques introuvables : " + file);
        List<PublicKey> keys = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            keys.add(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(line))));
        }
        if (keys.isEmpty()) fail("Aucune clé publique dans " + file + " (commande genkey)");
        return keys;
    }

    /** Corps + ligne `signature=` (ECDSA P-256 / SHA-256 sur les octets du corps, comme le vérifie l'app). */
    static String signBody(String body, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(body.getBytes(StandardCharsets.UTF_8));
        return body + "signature=" + Base64.getEncoder().encodeToString(s.sign()) + "\n";
    }

    /** Corps signé, si l'une des clés valide la dernière ligne `signature=` ; sinon arrêt. */
    static String verifiedBody(byte[] all, List<PublicKey> keys) throws Exception {
        String trimmed = new String(all, StandardCharsets.UTF_8).replaceAll("[\r\n]+$", "");
        int cut = trimmed.lastIndexOf('\n') + 1;
        String last = trimmed.substring(cut).trim();
        if (!last.startsWith("signature=")) throw new IOException("pas de ligne signature= à la fin");
        String body = trimmed.substring(0, cut);
        byte[] sig = Base64.getDecoder().decode(last.substring("signature=".length()));
        for (PublicKey k : keys) {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(k);
            s.update(body.getBytes(StandardCharsets.UTF_8));
            if (s.verify(sig)) return body;
        }
        throw new IOException("signature invalide pour toutes les clés");
    }

    static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /**
     * Fichier lisible par son seul propriétaire dès sa création : la clé n'existe
     * jamais, même un instant, avec les droits par défaut. Sous Windows, le
     * dossier personnel est déjà réservé à l'utilisateur.
     */
    static void writeOwnerOnly(Path path, String content) throws Exception {
        Files.deleteIfExists(path);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } else {
            Files.createFile(path);
        }
        Files.writeString(path, content, StandardOpenOption.TRUNCATE_EXISTING);
    }

    static void fail(String message) {
        System.err.println(message);
        System.exit(1);
    }
}
