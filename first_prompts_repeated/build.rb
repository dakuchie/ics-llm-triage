# Old run's own prompt code (read from llm_rate.rb, unmodified) applied to the new 140-advisory memorisation set.
require 'json'; require 'digest'
OT, MEMF, OUT = ARGV
src = File.read("#{OT}/tools/llm_rate.rb")
eval src[/^SYSTEM = <<~S.*?^S$/m]; eval src[/^def role_text.*?^end$/m]; eval src[/^def prompt_for.*?^end$/m]
rows = JSON.parse(File.read("#{OT}/results/advisory_cves.json")).select { |r| r['date'] >= '2023' }.group_by { |r| r['adv'] }
assets = JSON.parse(File.read("#{OT}/data/utility_model.json"))['assets'].map { |a| a.merge('re' => Regexp.new(a['match'], Regexp::IGNORECASE)) }
mem = JSON.parse(File.read(MEMF)); puts "missing: #{mem.reject { |a| rows[a] }.inspect}"
File.write("#{OUT}/system_old.txt", SYSTEM); n = 0
File.open("#{OUT}/tasks_old.jsonl", 'w') { |f| [true, false].each { |masked| mem.each { |a| rs = (rows[a] || []).uniq { |r| r['cve'] }
  rs.each_slice(40).with_index { |ch, i| n += 1; f.puts JSON.generate(task: "#{masked ? 'masked' : 'open'}|#{a}|#{i}", unmasked: !masked, advisory: a, ids: ch.each_with_index.to_h { |r, k| ["V#{k + 1}", r['cve']] }, prompt: prompt_for(a, ch, rs, assets, masked)) } } } }
puts "tasks #{n}"
