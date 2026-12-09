-- Optional cross-checks run when present: Sparkle's sign_update ($SPARKLE_BIN or Tattle's DerivedData), xmllint,
-- and a real published feed + DMG ($APPCAST_ARCHIVES, default Tattle's release archives).
package.path = "lib/?.lua;" .. package.path
local appcast, crypto, b64, proc, fs = require("appcast"), require("crypto"), require("base64"), require("proc"), require("fs")
local n = 0
local function short(v) v = tostring(v); return #v > 200 and v:sub(1, 200) .. "..." or v end
local function eq(a, b, msg) n = n + 1; if a ~= b then error((msg or "") .. ": got " .. short(a) .. " want " .. short(b), 2) end end
local HOME = os.getenv("HOME")

-- RFC 822 dates
eq(appcast.rfc822(0, true), "Thu, 01 Jan 1970 00:00:00 +0000")
eq(appcast.rfc822(1796233830, true), "Wed, 02 Dec 2026 17:50:30 +0000")
local d = appcast.rfc822(1796233830)
eq(d, proc.output({ "date", "-r", "1796233830", "+%a, %d %b %Y %H:%M:%S %z" }, { env = { LC_ALL = "C" } }), "local zone like date(1)")

-- signing
local seed, pub = crypto.ed25519_keypair()
local key = b64.encode(seed)
local tmp = fs.mkdtemp("appcast-test")
local blob = crypto.random(300000)
fs.write(tmp .. "/App.dmg", blob)
local sig, len = appcast.sign_file(tmp .. "/App.dmg", key)
eq(len, 300000); eq(#b64.decode(sig), 64)
eq(appcast.verify_file(tmp .. "/App.dmg", sig, b64.encode(pub)), true, "verify")
eq(appcast.verify(blob .. "x", sig, b64.encode(pub)), false, "tampered")
eq(appcast.verify(blob, sig, b64.encode(crypto.random(32))), false, "other key")
eq(appcast.verify(blob, "garbage", b64.encode(pub)), false, "bad sig text")
eq(appcast.public_key(key), b64.encode(pub)); eq(appcast.public_key(b64.encode(seed .. pub)), b64.encode(pub), "64-byte key")
eq(select(1, appcast.sign(blob, b64.encode(seed .. pub))), sig, "64-byte key signs the same")
eq(pcall(appcast.sign, blob, "short"), false, "bad key raises")

-- byte-for-byte against Sparkle's sign_update
local sparkle = os.getenv("SPARKLE_BIN") or (HOME .. "/Library/Developer/TattleRelease/DerivedData/SourcePackages/artifacts/sparkle/Sparkle/bin")
if fs.isfile(sparkle .. "/sign_update") then
  fs.write(tmp .. "/key", key, { mode = 384 })
  local out = proc.output({ sparkle .. "/sign_update", "--ed-key-file", tmp .. "/key", tmp .. "/App.dmg" })
  eq(out, string.format('sparkle:edSignature="%s" length="%d"', sig, len), "same output as sign_update")
  local r = proc.run({ sparkle .. "/sign_update", "--verify", "--ed-key-file", tmp .. "/key", tmp .. "/App.dmg", sig })
  eq(r.ok, true, "sign_update --verify accepts ours")
else
  io.stderr:write("appcast: sign_update not found, skipped the Sparkle cross-check\n")
end

-- writing a feed
local items = {
  { title = "1.0.0", version = "100", short_version = "1.0.0", pub_date = 1796233830, link = "https://example.com",
    minimum_system_version = "26.0", hardware_requirements = "arm64", description = "<p>First & best</p>",
    enclosure = { url = "https://example.com/App-1.0.0.dmg", length = len, ed_signature = sig } },
  { title = "1.1.0", version = "110", short_version = "1.1.0", pub_date = "Thu, 03 Dec 2026 10:00:00 -0500",
    channel = "beta", release_notes_link = "https://example.com/notes?a=1&b=2", critical = "1.0.0",
    phased_rollout_interval = 86400,
    enclosure = { url = "https://example.com/App-1.1.0.dmg", length = 5, ed_signature = sig },
    deltas = { { url = "https://example.com/App110-100.delta", delta_from = "100", length = 7, ed_signature = sig,
                 sparkle_executable_size = 976464, sparkle_locales = "de,he" } } },
}
local xml = appcast.feed({ title = "Demo <App>", items = items })
eq(xml:find("<title>Demo &lt;App&gt;</title>", 1, true) ~= nil, true, "escaped title")
eq(xml:find("<sparkle:version>110</sparkle:version>", 1, true) < xml:find("<sparkle:version>100</sparkle:version>", 1, true), true, "newest first")
eq(xml:find('<description><![CDATA[<p>First & best</p>]]></description>', 1, true) ~= nil, true, "CDATA")
eq(xml:find('notes?a=1&amp;b=2', 1, true) ~= nil, true, "escaped link")
eq(xml:find('<sparkle:criticalUpdate sparkle:version="1.0.0"/>', 1, true) ~= nil, true, "critical")
eq(xml:find('<enclosure url="https://example.com/App110-100.delta" sparkle:deltaFrom="100" length="7" type="application/octet-stream" sparkle:deltaFromSparkleExecutableSize="976464" sparkle:deltaFromSparkleLocales="de,he" sparkle:edSignature="', 1, true) ~= nil, true, "delta attribute order like generate_appcast")
if proc.which("xmllint") then
  local r = proc.run({ "xmllint", "--noout", "-" }, { stdin = xml }); eq(r.ok, true, "xmllint: " .. r.stderr)
end

-- reading it back
local f = appcast.parse(xml)
eq(f.title, "Demo <App>"); eq(#f.items, 2)
local a, b = f.items[2], f.items[1]
eq(a.version, "100"); eq(a.description, "<p>First & best</p>"); eq(a.enclosure.length, len); eq(a.enclosure.ed_signature, sig)
eq(a.minimum_system_version, "26.0"); eq(a.pub_date, appcast.rfc822(1796233830))
eq(b.channel, "beta"); eq(b.critical, "1.0.0"); eq(b.release_notes_link, "https://example.com/notes?a=1&b=2")
eq(b.phased_rollout_interval, 86400); eq(#b.deltas, 1); eq(b.deltas[1].delta_from, "100"); eq(b.deltas[1].sparkle_locales, "de,he")
eq(appcast.latest(xml).version, "110")
-- regenerate from parsed items (without raw xml) gives the same document
for _, it in ipairs(f.items) do it.xml = nil end
eq(appcast.feed({ title = f.title, items = f.items }), xml, "parse -> feed round trip")

-- add / remove
local x2 = appcast.add(xml, { version = "105", short_version = "1.0.5", pub_date = 1796233830,
  enclosure = { url = "https://example.com/App-1.0.5.dmg", length = 1, ed_signature = sig } })
local vs = {}
for _, it in ipairs(appcast.parse(x2).items) do vs[#vs + 1] = it.version end
eq(table.concat(vs, ","), "110,105,100", "inserted in order")
local x3 = appcast.add(x2, { version = "105", short_version = "1.0.5-fixed", pub_date = 1796233830,
  enclosure = { url = "u", length = 1, ed_signature = sig } })
eq(#appcast.parse(x3).items, 3, "same version replaced"); eq(appcast.parse(x3).items[2].short_version, "1.0.5-fixed")
eq(appcast.remove(x2, "105"), xml, "remove restores the original text exactly")
eq(#appcast.parse(appcast.add(appcast.feed({ title = "E" }), items[1])).items, 1, "add to empty feed")

-- a real published feed: parse, and verify the newest DMG's signature with the app's public key
local arch = os.getenv("APPCAST_ARCHIVES") or (HOME .. "/Library/Developer/TattleRelease/archives")
local TATTLE_PUB = "YVGvZeEThtFH1CoRqo47w8ohNxyoMN7cBPJFnLR/Wi4=" -- Tattle's SUPublicEDKey (public)
if fs.isfile(arch .. "/appcast.xml") then
  local real = fs.read(arch .. "/appcast.xml")
  local feed = appcast.parse(real)
  eq(#feed.items > 0, true, "real feed has items")
  local top = appcast.latest(real)
  local dmg = arch .. "/" .. top.enclosure.url:match("([^/]+)$")
  if fs.isfile(dmg) and (os.getenv("APPCAST_PUBKEY") or feed.title == "Tattle") then
    eq(fs.stat(dmg).size, top.enclosure.length, "length matches the DMG")
    eq(appcast.verify_file(dmg, top.enclosure.ed_signature, os.getenv("APPCAST_PUBKEY") or TATTLE_PUB), true, "real DMG signature verifies")
    local checked = 0
    for _, dl in ipairs(top.deltas or {}) do
      local p = arch .. "/" .. dl.url:match("([^/]+)$")
      if fs.isfile(p) then
        eq(appcast.verify_file(p, dl.ed_signature, os.getenv("APPCAST_PUBKEY") or TATTLE_PUB), true, "delta " .. p); checked = checked + 1
      end
    end
    io.stderr:write(string.format("appcast: verified %s and %d deltas from the real feed\n", fs.basename(dmg), checked))
  end
  -- removing then re-adding the newest raw item gives back the identical file
  eq(appcast.add(appcast.remove(real, top.version), top.xml), real, "real feed remove+add is lossless")
else
  io.stderr:write("appcast: no real feed found, skipped\n")
end
fs.rm_rf(tmp)
-- parser details: single-quoted attributes, a localized notes link before the plain one, a description holding tags,
-- entities, and an enclosure inside the deltas not mistaken for the item's own
do
  local feed = [=[<rss><channel><title>T &amp; Co</title><item>
  <title>Version 2.0</title>
  <description><![CDATA[<p>New <b>things</b></p><enclosure url="fake"/>]]></description>
  <sparkle:releaseNotesLink xml:lang="de">https://x/de.html</sparkle:releaseNotesLink>
  <sparkle:releaseNotesLink>https://x/en.html</sparkle:releaseNotesLink>
  <sparkle:version>20</sparkle:version>
  <sparkle:deltas><enclosure url="https://x/d.delta" sparkle:deltaFrom="19" length="5"/></sparkle:deltas>
  <enclosure url='https://x/a&amp;b.zip' length='42' sparkle:edSignature="c2ln+/=="/>
</item></channel></rss>]=]
  local f = appcast.parse(feed)
  eq(f.title, "T & Co", "channel title decoded")
  local it = f.items[1]
  eq(it.release_notes_link, "https://x/en.html", "localized notes link skipped")
  eq(it.description, '<p>New <b>things</b></p><enclosure url="fake"/>', "CDATA description kept as is")
  eq(it.enclosure.url, "https://x/a&b.zip", "single-quoted attribute decoded")
  eq(it.enclosure.length, 42); eq(it.enclosure.ed_signature, "c2ln+/==")
  eq(#it.deltas, 1); eq(it.deltas[1].delta_from, "19"); eq(it.version, "20")
end
print("ok " .. n .. " tests")
