# Tests for the split between the generic part (OpenNebulaReader, HookCommon)
# and the Confirmate part (ConfirmateExporter).
#
# Run: ruby tests/test_exporter.rb

require 'minitest/autorun'
require 'logger'
require 'tempfile'

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'hook_common'

class TestExporter < Minitest::Test
  TOE_UUID = '11111111-2222-3333-4444-555555555555'

  # Records evidence instead of sending it.
  class FakeClient
    attr_reader :sent

    def initialize
      @sent = []
    end

    def store_evidence(evidence)
      @sent << evidence.dig('resource').keys.first
    end
  end

  def setup
    @config = { 'evidence' => { 'target_of_evaluation_id' => TOE_UUID } }
    @logger = Logger.new(nil)
  end

  def fixture(name)
    File.read(File.expand_path("fixtures/#{name}", __dir__))
  end

  def exporter_with_fake_client
    exporter = ConfirmateExporter.new(@config, @logger)
    client = FakeClient.new
    exporter.instance_variable_set(:@client, client)
    [exporter, client]
  end

  # --- Engine selection ---

  def test_engine_defaults_to_confirmate
    assert_instance_of ConfirmateExporter, HookCommon.create_exporter(@config, @logger)
  end

  def test_engine_confirmate_is_accepted
    config = @config.merge('engine' => 'confirmate')
    assert_instance_of ConfirmateExporter, HookCommon.create_exporter(config, @logger)
  end

  def test_unknown_engine_is_rejected_with_a_clear_message
    error = assert_raises(RuntimeError) do
      HookCommon.create_exporter(@config.merge('engine' => 'other'), @logger)
    end
    assert_match(/Unknown engine 'other'/, error.message)
  end

  # --- ConfirmateExporter sends the right evidence for each event ---

  def test_vm_sends_vm_then_nics_then_disks
    exporter, client = exporter_with_fake_client
    exporter.vm(fixture('vm_template.xml'))
    assert_equal 'virtualMachine', client.sent.first
    assert_includes client.sent, 'networkInterface'
    assert_equal 'blockStorage', client.sent.last
  end

  def test_nic_sends_nics_then_vm
    exporter, client = exporter_with_fake_client
    exporter.nic(fixture('vm_template.xml'))
    assert_equal 'networkInterface', client.sent.first
    assert_equal 'virtualMachine', client.sent.last
  end

  def test_user_skips_service_account
    exporter, client = exporter_with_fake_client
    exporter.user(fixture('user_serveradmin.xml'))
    assert_empty client.sent
  end

  def test_user_sends_identity
    exporter, client = exporter_with_fake_client
    exporter.user(fixture('user_admin_mfa.xml'))
    assert_equal ['identity'], client.sent
  end

  def test_image_and_datastore
    exporter, client = exporter_with_fake_client
    exporter.image(fixture('image_template.xml'))
    exporter.datastore(fixture('datastore_public.xml'))
    assert_equal %w[vmImage objectStorage], client.sent
  end

  # --- OpenNebulaReader returns plain values ---

  def test_log_retention_in_seconds
    file = Tempfile.new('logrotate')
    file.write("weekly\nrotate 52\n")
    file.close
    assert_equal 52 * 7 * 24 * 3600, OpenNebulaReader.log_retention_seconds(file.path)
  ensure
    file&.unlink
  end

  def test_log_retention_nil_when_file_missing
    assert_nil OpenNebulaReader.log_retention_seconds('/nonexistent/logrotate')
  end
end
