#!/usr/bin/ruby
# =============================================================================
# confirmate_nic_evidence.rb - NIC and security group attach/detach evidence hook
# =============================================================================
# OpenNebula API hook triggered on one.vm.attachnic, one.vm.detachnic,
# one.vm.attachsg and one.vm.detachsg calls.
# Passes the VM XML after the call to the exporter.
#
# Usage (via hook template):
#   COMMAND = "confirmate_nic_evidence.rb"
#   ARGUMENTS = "$API"
#   ARGUMENTS_STDIN = "YES"
#   CALL = "one.vm.attachnic"
#
# Part of the OneCompliance add-on (OpenNebula/addon-compliance)
# =============================================================================

ONE_LOCATION = ENV['ONE_LOCATION']
HOOKS_LIB = if ONE_LOCATION
              ONE_LOCATION + '/var/remotes/hooks/confirmate-evidence/lib'
            else
              '/var/lib/one/remotes/hooks/confirmate-evidence/lib'
            end
$LOAD_PATH << HOOKS_LIB

# Never block OpenNebula: if the add-on can't be loaded, log and exit 0.
begin
  require 'hook_common'
rescue ScriptError, StandardError => e
  $stderr.puts "confirmate_nic_evidence: failed to load dependencies: #{e.message}"
  exit 0
end

HookCommon.run('confirmate_nic_evidence') do |api_xml, exporter, logger|
  # For one.vm.attachnic and one.vm.detachnic the payload carries the VM XML
  # after the call. one.vm.attachsg and one.vm.detachsg post only the call
  # parameters, so the VM is read back with its id (second IN parameter).
  vm_xml, vm_id = HookCommon.extra_resource(api_xml, 'VM') || HookCommon.read_back(api_xml, 'onevm', logger)
  next if vm_xml.nil?

  logger.info("NIC change detected for VM #{vm_id}")
  exporter.nic(vm_xml)
end
