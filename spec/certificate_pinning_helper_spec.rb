# frozen_string_literal: true

require "spec_helper"
require "ai_root_shield/certificate_pinning_helper"

RSpec.describe AiRootShield::CertificatePinningHelper do
  let(:helper) { described_class.new }
  let(:test_cert) do
    # Create a test certificate for pinning tests
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse("/CN=test.example.com")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now
    cert.not_after = Time.now + 365 * 24 * 60 * 60
    cert.sign(key, OpenSSL::Digest::SHA256.new)
    cert
  end

  describe "#initialize" do
    it "creates helper with default configuration" do
      expect(helper).to be_instance_of(described_class)
    end

    it "accepts custom configuration" do
      custom_helper = described_class.new(algorithm: "sha1", strict_mode: true)
      expect(custom_helper).to be_instance_of(described_class)
    end
  end

  describe "#add_pin" do
    it "adds certificate pin for host" do
      pins = ["sha256/YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]
      helper.add_pin("example.com", pins)
      
      status = helper.pinning_status
      expect(status[:hosts]).to include("example.com")
    end

    it "normalizes host names" do
      pins = ["sha256/YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]
      helper.add_pin("https://example.com/path", pins)
      
      status = helper.pinning_status
      expect(status[:hosts]).to include("example.com")
    end
  end

  describe "#extract_pin" do
    it "extracts SHA256 pin from certificate" do
      pin = helper.extract_pin(test_cert, "sha256")
      expect(pin).to start_with("sha256/")
      expect(pin.length).to be > 10
    end

    it "extracts SHA1 pin from certificate" do
      pin = helper.extract_pin(test_cert, "sha1")
      expect(pin).to start_with("sha1/")
      expect(pin.length).to be > 10
    end

    it "raises error for unsupported algorithm" do
      expect {
        helper.extract_pin(test_cert, "md5")
      }.to raise_error(ArgumentError, /Unsupported algorithm/)
    end
  end

  describe "#validate_pin" do
    let(:test_pin) { helper.extract_pin(test_cert, "sha256") }

    before do
      helper.add_pin("test.example.com", [test_pin])
    end

    it "validates correct pin" do
      result = helper.validate_pin("test.example.com", [test_cert])
      expect(result[:valid]).to be true
      expect(result[:reason]).to eq("pin_match_found")
    end

    it "rejects incorrect pin" do
      wrong_pin = "sha256/wrongpinvalue123456789012345678901234567890="
      helper.add_pin("wrong.example.com", [wrong_pin])
      
      result = helper.validate_pin("wrong.example.com", [test_cert])
      expect(result[:valid]).to be false
      expect(result[:reason]).to eq("no_pin_match")
    end

    it "returns valid for host without pin configured" do
      result = helper.validate_pin("nopins.example.com", [test_cert])
      expect(result[:valid]).to be true
      expect(result[:reason]).to eq("no_pin_configured")
    end

    it "handles empty certificate chain" do
      result = helper.validate_pin("test.example.com", [])
      expect(result[:valid]).to be false
      expect(result[:reason]).to eq("empty_certificate_chain")
    end
  end

  describe "#load_ca_pins" do
    it "loads Let's Encrypt CA pins" do
      helper.load_ca_pins("letsencrypt", ["example.com"])
      
      status = helper.pinning_status
      expect(status[:hosts]).to include("example.com")
    end

    it "raises error for unknown CA" do
      expect {
        helper.load_ca_pins("unknown_ca", ["example.com"])
      }.to raise_error(ArgumentError, /Unknown CA/)
    end
  end

  describe "#pinning_status" do
    it "returns current pinning status" do
      status = helper.pinning_status
      
      expect(status).to have_key(:enabled)
      expect(status).to have_key(:total_hosts)
      expect(status).to have_key(:hosts)
      expect(status).to have_key(:cache_size)
      expect(status).to have_key(:configuration)
    end
  end

  describe "#remove_pin" do
    it "removes pin for host" do
      pins = ["sha256/YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]
      helper.add_pin("example.com", pins)
      
      expect(helper.pinning_status[:hosts]).to include("example.com")
      
      helper.remove_pin("example.com")
      expect(helper.pinning_status[:hosts]).not_to include("example.com")
    end
  end

  describe "#clear_cache" do
    it "clears validation cache" do
      pins = ["sha256/YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]
      helper.add_pin("example.com", pins)
      
      # Perform validation to populate cache
      helper.validate_pin("example.com", [test_cert])
      expect(helper.pinning_status[:cache_size]).to be > 0
      
      helper.clear_cache
      expect(helper.pinning_status[:cache_size]).to eq(0)
    end
  end

  describe "integration scenarios" do
    it "handles multiple hosts with different pins" do
      pin1 = helper.extract_pin(test_cert, "sha256")
      pin2 = "sha256/differentpinvalue123456789012345678901234567890="
      
      helper.add_pin("host1.example.com", [pin1])
      helper.add_pin("host2.example.com", [pin2])
      
      result1 = helper.validate_pin("host1.example.com", [test_cert])
      result2 = helper.validate_pin("host2.example.com", [test_cert])
      
      expect(result1[:valid]).to be true
      expect(result2[:valid]).to be false
    end

    it "supports backup pins" do
      primary_pin = "sha256/primarypin123456789012345678901234567890="
      backup_pin = helper.extract_pin(test_cert, "sha256")
      
      helper.add_pin("example.com", [primary_pin], backup_pins: [backup_pin])
      
      result = helper.validate_pin("example.com", [test_cert])
      expect(result[:valid]).to be true
    end
  end
end
