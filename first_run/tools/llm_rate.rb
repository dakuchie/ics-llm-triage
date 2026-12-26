# Ask Claude to rate each CVE in an ICS advisory for a reference water utility.
# Usage: ruby llm_rate.rb --set held|pre|util --model haiku [--unmasked] [--limit N] [--workers 6]
#        ruby llm_rate.rb --backend ollama --model olmo2:7b --chunk 8 --workers 1 ...  (local open-weight model)
require 'json'; require 'optparse'; require 'open3'; require 'tmpdir'; require 'digest'; require 'date'; require 'net/http'
O = { set: 'held', model: 'haiku', masked: true, limit: nil, workers: 6, backend: 'claude', chunk: 40,
      ollama: ENV.fetch('OLLAMA_URL', 'http://127.0.0.1:11434'), advs: nil,
      claude: ENV.fetch('CLAUDE_BIN', 'claude') }
OptionParser.new { |o|
  o.on('--set S') { |v| O[:set] = v }; o.on('--model M') { |v| O[:model] = v }
  o.on('--unmasked') { O[:masked] = false }; o.on('--limit N', Integer) { |v| O[:limit] = v }
  o.on('--workers N', Integer) { |v| O[:workers] = v }
  o.on('--backend B') { |v| O[:backend] = v }; o.on('--chunk N', Integer) { |v| O[:chunk] = v }
  o.on('--advs LIST') { |v| O[:advs] = v.split(',') } }.parse!
ROOT = File.expand_path('..', __dir__)
rows = JSON.parse(File.read("#{ROOT}/results/advisory_cves.json")).select { |r| r['date'] >= '2023' }
model = JSON.parse(File.read("#{ROOT}/data/utility_model.json"))
assets = model['assets'].map { |a| a.merge('re' => Regexp.new(a['match'], Regexp::IGNORECASE)) }
sets = JSON.parse(File.read("#{ROOT}/results/llm_sets.json"))
advs = sets[O[:set]]; advs &= O[:advs] if O[:advs]; advs = advs.first(O[:limit]) if O[:limit]
by_adv = rows.group_by { |r| r['adv'] }
tag = O[:model].split(':').first
out = "#{ROOT}/results/llm_#{O[:set]}_#{tag}_#{O[:masked] ? 'masked' : 'unmasked'}.jsonl"
done = File.exist?(out) ? File.readlines(out).map { |l| j = JSON.parse(l); "#{j['adv']}##{j['chunk']}" if j['ok'] }.compact : []

SYSTEM = <<~S.freeze
  You are an operational technology (OT) security analyst helping a small drinking-water utility decide which
  industrial control system vulnerabilities to address first. Rate each vulnerability from the advisory alone.
  Reply with JSON only, no prose, in exactly this form:
  {"ratings":[{"id":"V1","exploit":0-4,"consequence":0-4,"techniques":["T0xxx"],"control":"...","mitigation":"M0xxx"}]}
  exploit: how likely it is to be exploited in the wild within 12 months (0 very unlikely, 1 unlikely, 2 possible, 3 likely, 4 very likely).
  consequence: the worst physical consequence an attacker could cause at this utility through this flaw:
    4 risk to public health (chemical overdosing or underdosing, loss of disinfection);
    3 loss of treatment or pressure (boil-water notice or outage); 2 degraded operation of one station with manual fallback;
    1 loss of visibility or records only; 0 no process effect.
  techniques: up to 3 MITRE ATT&CK for ICS technique IDs on the attack path.
  control: one specific compensating control the utility can apply without a vendor patch, in at most 25 words.
  mitigation: the MITRE ATT&CK for ICS mitigation ID that control belongs to.
S

def role_text(list, assets)
  m = assets.select { |a| list.any? { |p| p =~ a['re'] } }
  return 'No asset at this utility is known to use these products. Rate the consequence for their typical role in a small drinking-water utility.' if m.empty?
  'At this utility the affected products are used as: ' + m.map { |a| "#{a['name']} (Purdue level #{a['level']}, reachable from the #{a['reach']}; #{a['role']})" }.join('; ') + '.'
end

def prompt_for(adv, chunk, rs, assets, masked)
  t = +''
  t << "Advisory #{adv}, published #{rs[0]['date']}\n" unless masked
  t << "Title: #{rs[0]['title']}\n"
  t << "Affected products: #{rs[0]['products'].first(12).map { |p| p.tr('|', ' ') }.join('; ')}\n"
  t << "Summary: #{rs[0]['summary'][0, 400]}\n" unless rs[0]['summary'].empty?
  t << role_text(rs[0]['products'], assets) << "\n\nVulnerabilities:\n"
  chunk.each_with_index do |r, i|
    d = r['desc'].to_s
    d = d.gsub(/CVE-\d{4}-\d+/, '[id]').gsub(/ICSA-\d\d-\d+-\d+|SSA-\d+/, '[ref]') if masked
    t << "#{masked ? "V#{i + 1}" : "V#{i + 1} (#{r['cve']})"}: #{r['cwe_name']}. CVSS #{r['cvss']} #{r['vector']}. #{d[0, 350]}\n"
  end
  t << "\nRate every vulnerability V1 to V#{chunk.size}."
end

def call(prompt)
  return call_ollama(prompt) if O[:backend] == 'ollama'
  cmd = [O[:claude], '-p', '--model', O[:model], '--tools', '', '--system-prompt', SYSTEM,
         '--output-format', 'json', '--no-session-persistence', '--strict-mcp-config']
  3.times do |k|
    o, e, = Open3.capture3(*cmd, stdin_data: prompt, chdir: Dir.tmpdir)
    r = JSON.parse(o) rescue (sleep(2 * (k + 1)); next)
    if r['is_error'] then raise "backend: #{r['result']}" if r['result'].to_s =~ /log ?in/i; sleep(3 * (k + 1)); next; end
    txt = r['result'].to_s; js = txt[/\{.*\}/m]
    parsed = JSON.parse(js) rescue nil
    return [parsed, r['total_cost_usd'].to_f, txt] if parsed && parsed['ratings']
    sleep 1
  end
  [nil, 0.0, '']
end

# Local open-weight model through Ollama. Same user prompt; the system prompt asks only for the two ratings that
# RQ1 and RQ2 use, and a JSON schema forces exactly one rating per vulnerability (a 7B model otherwise stops after V1).
SYSTEM_OPEN = SYSTEM.sub(/\{"ratings".*?\}\]\}/, '{"ratings":[{"id":"V1","exploit":0-4,"consequence":0-4}]}')
                    .sub(/^techniques:.*\z/m, "  Give one rating for every vulnerability listed, in order.\n").freeze

def schema_for(n)
  { type: 'object', required: ['ratings'], properties: { ratings: { type: 'array', minItems: n, maxItems: n,
    items: { type: 'object', required: %w[id exploit consequence], properties: {
      id: { type: 'string', enum: (1..n).map { |i| "V#{i}" } },
      exploit: { type: 'integer', enum: [0, 1, 2, 3, 4] }, consequence: { type: 'integer', enum: [0, 1, 2, 3, 4] } } } } } }
end

def call_ollama(prompt)
  uri = URI("#{O[:ollama]}/api/chat")
  n = prompt[/V1 to V(\d+)\.\z/, 1].to_i
  body = { model: O[:model], stream: false, format: schema_for(n),
           options: { temperature: 0, seed: 42, num_ctx: 4096 },
           messages: [{ role: 'system', content: SYSTEM_OPEN }, { role: 'user', content: prompt }] }
  3.times do
    res = Net::HTTP.start(uri.host, uri.port, read_timeout: 3600) { |h| h.post(uri.path, JSON.generate(body), 'Content-Type' => 'application/json') }
    r = JSON.parse(res.body) rescue next
    txt = r.dig('message', 'content').to_s
    parsed = JSON.parse(txt[/\{.*\}/m] || '') rescue nil
    $stats << [r['prompt_eval_count'], r['prompt_eval_duration'], r['eval_count'], r['eval_duration']]
    return [parsed, 0.0, txt] if parsed && parsed['ratings'].is_a?(Array) && parsed['ratings'].size == n
  end
  [nil, 0.0, '']
end
$stats = []

jobs = []
advs.each do |a|
  rs = (by_adv[a] || []).uniq { |r| r['cve'] }
  rs.each_slice(O[:chunk]).with_index { |ch, i| jobs << [a, i, rs, ch] unless done.include?("#{a}##{i}") }
end
puts "#{jobs.size} calls to make (#{done.size} done) -> #{out}"
q = Queue.new; jobs.each { |j| q << j }; mx = Mutex.new; cost = 0.0; n = 0
File.open(out, 'a') do |f|
  Array.new(O[:workers]) {
    Thread.new {
      while (j = (q.pop(true) rescue nil))
        a, i, rs, ch = j
        res, c, raw = call(prompt_for(a, ch, rs, assets, O[:masked]))
        rec = { adv: a, chunk: i, ok: !res.nil?, cves: ch.map { |r| r['cve'] }, ratings: res && res['ratings'], cost: c }
        rec[:raw] = raw[0, 500] unless res
        mx.synchronize { f.puts JSON.generate(rec); f.flush; cost += c; n += 1
                         puts "#{n}/#{jobs.size} $#{cost.round(2)}" if (n % 25).zero? || n == jobs.size }
      end } }.each(&:join)
end
puts "total cost this run: $#{cost.round(3)}"
unless $stats.empty?
  pe, pd, ec, ed = $stats.transpose.map { |c| c.compact.sum }
  puts format('ollama: %d calls, prompt %d tok at %.1f tok/s, output %d tok at %.1f tok/s', $stats.size, pe, pe / (pd / 1e9), ec, ec / (ed / 1e9))
end
