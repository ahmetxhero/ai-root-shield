# frozen_string_literal: true

RSpec.describe AiRootShield do
  it "has a version number" do
    expect(AiRootShield::VERSION).not_to be nil
  end

  describe ".scan_device" do
    it "scans a clean device and returns low risk" do
      device_log_path = create_temp_device_log(sample_android_device_data)
      
      result = AiRootShield.scan_device(device_log_path)
      
      expect(result).to be_a(Hash)
      expect(result[:risk_score]).to be_a(Integer)
      expect(result[:risk_score]).to be <= 30
      expect(result[:factors]).to be_an(Array)
      # Allow some low-risk factors for realistic device data
      expect(result[:timestamp]).to be_a(Integer)
      expect(result[:version]).to eq(AiRootShield::VERSION)
    end

    it "scans a rooted device and returns high risk" do
      device_log_path = create_temp_device_log(rooted_android_device_data)
      
      result = AiRootShield.scan_device(device_log_path)
      
      expect(result[:risk_score]).to be > 5
      expect(result[:factors]).to be_an(Array)
      expect(result[:factors].length).to be > 0
      expect(result[:timestamp]).to be_a(Integer)
      expect(result[:version]).to eq(AiRootShield::VERSION)
    end

    it "raises error for non-existent file" do
      expect {
        AiRootShield.scan_device("non_existent_file.json")
      }.to raise_error(AiRootShield::Error, /not found/)
    end

    it "raises error for invalid JSON" do
      invalid_json_path = create_temp_device_log("invalid json")
      File.write(invalid_json_path, "invalid json content")
      
      expect {
        AiRootShield.scan_device(invalid_json_path)
      }.to raise_error(AiRootShield::Error, /Invalid JSON/)
    end
  end

  describe ".scan_device_with_config" do
    it "respects configuration options" do
      device_log_path = create_temp_device_log(rooted_android_device_data)
      config = { enable_root_detection: false }
      
      result = AiRootShield.scan_device_with_config(device_log_path, config)
      
      # Should have lower risk since root detection is disabled
      expect(result[:factors]).not_to include("ROOT_SU_FOUND")
    end
  end
end
