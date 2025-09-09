# frozen_string_literal: true

RSpec.describe AiRootShield::Analyzers::RootDetector do
  let(:detector) { described_class.new }

  describe "#analyze" do
    context "with clean Android device" do
      it "returns no risk factors" do
        device_data = sample_android_device_data
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to be_empty
        expect(result[:risk_score]).to eq(0)
      end
    end

    context "with rooted Android device" do
      it "detects root indicators" do
        device_data = rooted_android_device_data
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("ROOT_SU_FOUND")
        expect(result[:factors]).to include("SELINUX_PERMISSIVE")
        expect(result[:factors]).to include("BOOTLOADER_UNLOCKED")
        expect(result[:risk_score]).to be > 40
      end

      it "detects Magisk installation" do
        device_data = sample_android_device_data
        device_data[:installed_packages] << { "name" => "com.topjohnwu.magisk" }
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("ROOT_MAGISK_DETECTED")
      end

      it "detects SuperSU installation" do
        device_data = sample_android_device_data
        device_data[:installed_packages] << { "name" => "eu.chainfire.supersu" }
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("ROOT_SUPERUSER_DETECTED")
      end
    end

    context "with jailbroken iOS device" do
      it "detects Cydia installation" do
        device_data = sample_android_device_data
        device_data[:platform] = "ios"
        device_data[:file_system][:suspicious_files] = ["/Applications/Cydia.app"]
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("JAILBREAK_CYDIA")
      end

      it "detects MobileSubstrate" do
        device_data = sample_android_device_data
        device_data[:platform] = "ios"
        device_data[:file_system][:suspicious_files] = ["/Library/MobileSubstrate/MobileSubstrate.dylib"]
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("JAILBREAK_SUBSTRATE")
      end
    end
  end
end
