# Parse CISA ICS CSAF advisories into one row per (advisory, CVE).
require 'json'
kev = JSON.parse(File.read('data/kev.json'))['vulnerabilities'].map { |v| [v['cveID'], v['dateAdded']] }.to_h
rows = []
Dir.glob('data/csaf/*.json').sort.each do |f|
  d = JSON.parse(File.read(f)) rescue next
  doc = d['document']; id = doc.dig('tracking', 'id') || File.basename(f, '.json')
  date = doc.dig('tracking', 'initial_release_date').to_s[0, 10]
  notes = doc['notes'] || []
  nt = ->(t) { notes.find { |n| n['title'] == t }&.dig('text').to_s }
  vendors = []; products = []
  walk = lambda do |b, vendor|
    (b || []).each do |x|
      v = x['category'] == 'vendor' ? x['name'] : vendor
      vendors << v if x['category'] == 'vendor'
      products << [v, x['name']] if x['category'] == 'product_name'
      walk.(x['branches'], v)
    end
  end
  walk.(d.dig('product_tree', 'branches'), nil)
  (d['vulnerabilities'] || []).each do |v|
    next unless v['cve']
    s = (v['scores'] || []).map { |z| z['cvss_v3'] || z['cvss_v4'] }.compact.first || {}
    rows << { adv: id, date: date, title: doc['title'], vendors: vendors.uniq, products: products.uniq.map { |a, b| "#{a}|#{b}" },
              sectors: nt.('Critical infrastructure sectors'), summary: nt.('Summary')[0, 600],
              cve: v['cve'], cwe: v.dig('cwe', 'id'), cwe_name: v.dig('cwe', 'name'),
              cvss: s['baseScore'], vector: s['vectorString'],
              desc: (v['notes'] || []).find { |n| n['category'] == 'description' }&.dig('text').to_s[0, 900],
              rem: (v['remediations'] || []).map { |r| [r['category'], r['details'].to_s[0, 300]] },
              kev_date: kev[v['cve']] }
  end
end
File.write('results/advisory_cves.json', JSON.generate(rows))
puts "rows #{rows.size}, advisories #{rows.map { |r| r[:adv] }.uniq.size}, with cvss #{rows.count { |r| r[:cvss] }}"
puts "in KEV: #{rows.count { |r| r[:kev_date] }} (unique CVEs #{rows.select { |r| r[:kev_date] }.map { |r| r[:cve] }.uniq.size})"
by = Hash.new { |h, k| h[k] = [0, 0] }
rows.each { |r| y = r[:date][0, 4]; by[y][0] += 1; by[y][1] += 1 if r[:kev_date] }
by.sort.each { |y, (n, k)| puts "#{y}: #{n} CVE rows, #{k} in KEV" }
sec = Hash.new(0); rows.each { |r| r[:sectors].split(/,\s*/).each { |s| sec[s.strip] += 1 } }
puts sec.sort_by { |_, v| -v }.first(8).map { |k, v| "#{k}=#{v}" }.join('; ')
