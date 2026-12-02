# =============================================================================
# ConfirmateExporter - Sends OpenNebula evidence to Confirmate
# =============================================================================
# The exporter for the Confirmate compliance engine. Each hook calls one method
# of this class with the resource XML. The method builds the evidence with
# OntologyMapper and sends it with ConfirmateClient.
#
# To add another compliance engine, write a class with the same six methods
# (vm, nic, image, network, user, datastore) and select it in
# HookCommon.create_exporter.
#
# Part of the OneCompliance add-on (OpenNebula/addon-compliance)
# =============================================================================

$LOAD_PATH.unshift(File.dirname(__FILE__)) unless $LOAD_PATH.include?(File.dirname(__FILE__))
require 'opennebula_reader'
require 'ontology_mapper'
require 'confirmate_client'

class ConfirmateExporter
  # @param config [Hash] parsed YAML configuration
  # @param logger [Logger]
  def initialize(config, logger)
    @mapper = OntologyMapper.new(config)
    @client = ConfirmateClient.new(config, logger)
    @logger = logger
  end

  # VM state change. Sends the VM, one NetworkInterface per NIC and one
  # BlockStorage per disk. The security group rules let the mapper compute
  # SSH and RDP exposure (CIS 9.2, 9.3). The VM evidence lists the disk ids in
  # blockStorageIds, and Confirmate needs the disks to evaluate
  # VirtualMachineDiskEncryptionEnabled (CIS 4.3).
  def vm(vm_xml)
    sg_xml_by_id = OpenNebulaReader.fetch_sg_xml_by_id(vm_xml)

    @client.store_evidence(@mapper.map_vm(vm_xml, sg_xml_by_id: sg_xml_by_id))
    store_each(@mapper.map_nics(vm_xml, sg_xml_by_id: sg_xml_by_id), 'NIC')
    store_each(@mapper.map_block_storages(vm_xml), 'disk')
  end

  # NIC or security group attached or detached. Sends the NICs, then the VM
  # again so networkInterfaceIds shows the new NIC list. Both need the security
  # group rules, or the SSH and RDP labels disappear.
  def nic(vm_xml)
    sg_xml_by_id = OpenNebulaReader.fetch_sg_xml_by_id(vm_xml)

    store_each(@mapper.map_nics(vm_xml, sg_xml_by_id: sg_xml_by_id), 'NIC')
    @client.store_evidence(@mapper.map_vm(vm_xml, sg_xml_by_id: sg_xml_by_id))
  end

  def image(image_xml)
    @client.store_evidence(@mapper.map_image(image_xml))
  end

  def network(vnet_xml)
    @client.store_evidence(@mapper.map_network(vnet_xml))
  end

  # The mapper returns nil for the internal serveradmin account. Sending it
  # would show a privileged user without MFA that doesn't exist.
  def user(user_xml)
    evidence = @mapper.map_identity(user_xml)
    if evidence.nil?
      @logger.info('Service account, no Identity evidence sent')
      return
    end

    @client.store_evidence(evidence)
  end

  def datastore(ds_xml)
    @client.store_evidence(@mapper.map_datastore(ds_xml))
  end

  private

  # Sends each evidence and logs a failure instead of raising it, so that one
  # rejected NIC or disk doesn't stop the others.
  def store_each(evidences, kind)
    evidences.each do |evidence|
      begin
        @client.store_evidence(evidence)
      rescue StandardError => e
        @logger.warn("Failed to send #{kind} evidence: #{e.message}")
      end
    end
  end
end
