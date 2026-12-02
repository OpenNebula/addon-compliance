#!/usr/bin/ruby
# =============================================================================
# confirmate_vm_evidence.rb - VM state change evidence hook
# =============================================================================
# OpenNebula hook script triggered on VM state changes (RUNNING, POWEROFF, DONE).
# Passes the VM XML from the hook template to the exporter.
#
# Usage (via hook template):
#   COMMAND = "confirmate_vm_evidence.rb"
#   ARGUMENTS = "$TEMPLATE"
#   ARGUMENTS_STDIN = "YES"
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
  $stderr.puts "confirmate_vm_evidence: failed to load dependencies: #{e.message}"
  exit 0
end

HookCommon.run('confirmate_vm_evidence') do |vm_xml, exporter, _logger|
  exporter.vm(vm_xml)
end
