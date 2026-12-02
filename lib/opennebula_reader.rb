# =============================================================================
# OpenNebulaReader - Reads security facts from OpenNebula resource XML
# =============================================================================
# Generic part of the add-on. Every function here reads OpenNebula XML or the
# Front-end and returns plain Ruby values (booleans, strings, lists, hashes).
# Nothing here knows about a compliance engine or its evidence format, so a
# new engine can reuse all of it.
#
# The functions are module functions: call them as OpenNebulaReader.x, or
# include the module to use them as private helpers.
#
# Part of the OneCompliance add-on (OpenNebula/addon-compliance)
# =============================================================================

require 'rexml/document'

module OpenNebulaReader
  module_function

  # Returns the unique Security Group IDs referenced by a VM's NICs, so the
  # caller knows which security groups to read with `onesecgroup show -x`.
  #
  # @param vm_xml_str [String] OpenNebula VM XML
  # @return [Array<String>] unique SG id strings
  def self.security_group_ids(vm_xml_str)
    doc = REXML::Document.new(vm_xml_str)
    ids = []
    doc.root.each_element('TEMPLATE/NIC') do |nic|
      sg = nic.elements['SECURITY_GROUPS']&.text
      next if sg.nil? || sg.empty?

      sg.split(',').each { |s| ids << s.strip }
    end
    ids.reject(&:empty?).uniq
  rescue StandardError
    []
  end

  # Best-effort read of the security groups referenced by a VM's NICs. SG ids
  # are coerced to Integer before shelling out (no injection). Any failure
  # yields a smaller map, and the caller must then treat the rules as unknown
  # instead of claiming compliance.
  #
  # @param vm_xml_str [String] OpenNebula VM XML
  # @return [Hash] { sgId => `onesecgroup show -x` XML }
  def self.fetch_sg_xml_by_id(vm_xml_str)
    sg_xml_by_id = {}
    security_group_ids(vm_xml_str).each do |sgid|
      out = `onesecgroup show #{sgid.to_i} -x 2>/dev/null`
      sg_xml_by_id[sgid] = out if out && !out.strip.empty?
    end
    sg_xml_by_id
  rescue StandardError
    sg_xml_by_id || {}
  end

  # True only when the VM has at least one completed backup (`BACKUP_IDS`).
  # A populated `BACKUP_CONFIG` with no backup ever run does not count: a
  # policy that never executed protects nothing, so it reports false, the
  # strict reading agreed with CaixaBank for the pilot. An empty `<BACKUPS>`
  # block is likewise a real non-compliance rather than missing evidence.
  #
  # @param vm [REXML::Element] the VM root element
  # @return [Boolean]
  def vm_backups_enabled?(vm)
    ids = REXML::XPath.first(vm, 'BACKUPS/BACKUP_IDS')
    !ids.nil? && ids.elements.to_a.any?
  end

  # Element and attribute names whose value must never leave the front-end,
  # such as the password hash, TOKEN_PASSWORD, the 2FA secret, login tokens
  # and any PASSWORD in a VM CONTEXT.
  SECRET_NAME = /PASSWORD|PASSWD|SECRET|TOKEN/i.freeze

  # Walks the parsed XML, so nesting, attributes and CDATA cannot hide a
  # secret. If the XML does not parse, no raw XML is attached at all.
  def redact_secrets(xml)
    doc = REXML::Document.new(xml)
    doc.each_recursive do |el|
      el.attributes.each_attribute do |attr|
        attr.element.attributes[attr.expanded_name] = '[REDACTED]' if attr.name =~ SECRET_NAME
      end
      next unless el.name =~ SECRET_NAME

      el.children.to_a.each(&:remove)
      el.add_text('[REDACTED]')
    end
    out = +''
    doc.write(out)
    out
  rescue REXML::ParseException
    '[raw XML omitted because it could not be parsed for redaction]'
  end

  # Checks if a NIC has a public (non-RFC1918) IP address.
  #
  # @param nic [REXML::Element] NIC element
  # @return [Boolean] true if NIC has a public IP
  def public_nic?(nic)
    return true if text(nic, 'EXTERNAL')&.upcase == 'YES'

    # A global-unicast IPv6 address is internet-reachable by definition
    # (OpenNebula exposes it separately from link-local/ULA addresses).
    ip6_global = text(nic, 'IP6_GLOBAL')
    return true if ip6_global && !ip6_global.empty?

    ip = text(nic, 'IP')
    return false if ip.nil? || ip.empty?

    !private_ip?(ip)
  end

  # Determines whether an IP address is in RFC 1918 private ranges.
  #
  # @param ip [String] IPv4 address
  # @return [Boolean] true if private
  def private_ip?(ip)
    octets = ip.split('.').map(&:to_i)
    return true if octets.length != 4

    # 10.0.0.0/8
    return true if octets[0] == 10
    # 172.16.0.0/12
    return true if octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31
    # 192.168.0.0/16
    return true if octets[0] == 192 && octets[1] == 168
    # Loopback
    return true if octets[0] == 127

    false
  end

  # Reads the Front-end's logrotate policy for the OpenNebula logs and returns
  # the retention in seconds (31449600 = 52 weekly rotations). logrotate keeps
  # `rotate N` archives at `daily`/`weekly`/`monthly` cadence, so retention is
  # N * cadence. Returns nil when the file is missing or has no rotate count.
  #
  # @param path [String] logrotate file, for example /etc/logrotate.d/opennebula
  # @return [Integer, nil] retention in seconds
  def log_retention_seconds(path)
    return nil unless File.readable?(path)

    conf = File.read(path)
    rotate = conf[/^\s*rotate\s+(\d+)/, 1]
    return nil if rotate.nil?

    days_per_cycle = if conf =~ /^\s*daily\b/ then 1
                     elsif conf =~ /^\s*monthly\b/ then 30
                     else 7 # logrotate's default cadence block here is weekly
                     end
    rotate.to_i * days_per_cycle * 24 * 3600
  rescue StandardError
    nil
  end

  def logging_enabled?(vm)
    # Check for LOG section in USER_TEMPLATE or TEMPLATE
    log_elem = vm.elements['USER_TEMPLATE/LOG'] || vm.elements['TEMPLATE/LOG']
    return true if log_elem

    # Check for monitoring enabled
    monitoring = vm.elements['MONITORING']
    return true if monitoring && monitoring.elements.size > 0

    false
  end

  # Converts an OpenNebula epoch timestamp (seconds since 1970 as a string)
  # to an RFC 3339 UTC datetime. Returns nil on missing/zero/invalid input.
  #
  # @param epoch_str [String, nil] e.g. "1709013200"
  # @return [String, nil] RFC 3339 timestamp or nil
  def epoch_to_rfc3339(epoch_str)
    return nil if epoch_str.nil? || epoch_str.empty?

    secs = epoch_str.to_i
    return nil if secs <= 0

    Time.at(secs).utc.strftime('%Y-%m-%dT%H:%M:%SZ')
  end

  # Extracts text content from an XML element by XPath.
  #
  # @param element [REXML::Element] parent element
  # @param xpath [String] XPath expression
  # @return [String, nil] text content or nil
  def text(element, xpath)
    el = element.elements[xpath]
    el&.text
  end

  # Collects all matching elements (handles single element or array in ONE XML).
  # OpenNebula XML may have a single <NIC> or multiple <NIC> elements.
  #
  # @param element [REXML::Element] parent element
  # @param xpath [String] XPath to match
  # @return [Array<REXML::Element>] list of matching elements
  def collect_elements(element, xpath)
    results = []
    element.each_element(xpath) { |el| results << el }
    results
  end

  # Unique Security Group IDs referenced by this VM's NICs.
  def nic_security_group_ids(vm)
    ids = []
    collect_elements(vm, 'TEMPLATE/NIC').each do |nic|
      sg = text(nic, 'SECURITY_GROUPS')
      next if sg.nil? || sg.empty?

      sg.split(',').each { |s| ids << s.strip }
    end
    ids.reject(&:empty?).uniq
  end

  # True if the VM has at least one disk and every disk is encrypted (CIS 4.3).
  # The exact OpenNebula attribute can vary by setup; a non-empty, non-negative
  # ENCRYPTION (or ENCRYPT) value counts as encrypted. The raw XML is attached
  # so an assessor can verify the ground truth regardless.
  def disk_encrypted?(vm)
    disks = collect_elements(vm, 'TEMPLATE/DISK')
    return false if disks.empty?

    disks.all? do |d|
      v = (text(d, 'ENCRYPTION') || text(d, 'ENCRYPT') || '').strip.downcase
      !v.empty? && !%w[no none 0 false].include?(v)
    end
  end

  # Source descriptor of one inbound rule. An OpenNebula rule scopes its source
  # by IP (+SIZE, a count of addresses) or by NETWORK_ID; a rule with neither
  # accepts traffic from anywhere.
  def rule_source(rule)
    net = text(rule, 'NETWORK_ID').to_s
    return "vnet:#{net}" unless net.empty?

    ip = text(rule, 'IP').to_s
    return '0.0.0.0/0' if ip.empty?

    size = text(rule, 'SIZE').to_s
    size.empty? ? ip : "#{ip}/#{size}"
  end

  # Sources allowed to reach the management ports (SSH 22, RDP 3389), for the
  # `allowedSources` ontology field. Scoped to those ports on purpose: the CXB
  # bastion metrics ask who can reach SSH/RDP, and a single firewall-level list
  # mixing web traffic sources in would fail compliant NICs.
  def management_sources(rules)
    rules.select { |r| %w[ALL TCP].include?(r['protocol']) }
         .select { |r| range_includes?(r['range'], 22) || range_includes?(r['range'], 3389) }
         .map { |r| r['source'] }
         .uniq.sort
  end

  # Parses the INBOUND rules from an `onesecgroup show -x` XML string into a list
  # of {protocol, range, restricted_source} hashes.
  #
  # Returns nil (NOT []) when the XML is missing or unparseable, so map_vm can
  # distinguish "this SG genuinely has no inbound rules" (=> most restrictive,
  # []) from "we could not read this SG" (=> unknown, labels must be omitted).
  def parse_inbound_rules(sg_xml)
    return nil if sg_xml.nil? || sg_xml.strip.empty?

    doc = REXML::Document.new(sg_xml)
    rules = []
    REXML::XPath.each(doc, '//RULE') do |r|
      next unless (text(r, 'RULE_TYPE') || '').upcase == 'INBOUND'

      restricted = !(text(r, 'NETWORK_ID').to_s.empty? && text(r, 'IP').to_s.empty?)
      rules << {
        'protocol' => (text(r, 'PROTOCOL') || 'ALL').upcase,
        'range' => text(r, 'RANGE'),
        'restricted_source' => restricted,
        'source' => rule_source(r)
      }
    end
    rules
  rescue StandardError
    nil
  end

  # True if any inbound rule exposes `port` to an unrestricted source (internet):
  # protocol ALL or TCP, the port within RANGE (empty RANGE = all ports), and no
  # source network/IP restriction.
  def port_open_from_internet?(rules, port)
    rules.any? do |r|
      next false if r['restricted_source']
      next false unless %w[ALL TCP].include?(r['protocol'])

      range_includes?(r['range'], port)
    end
  end

  # OpenNebula RANGE is e.g. "22", "22,53,80", "1000:2000", or empty (all ports).
  def range_includes?(range, port)
    return true if range.nil? || range.strip.empty?

    range.split(',').any? do |part|
      part = part.strip
      if part.include?(':')
        lo, hi = part.split(':', 2).map(&:to_i)
        port >= lo && port <= hi
      else
        part.to_i == port
      end
    end
  end
end
