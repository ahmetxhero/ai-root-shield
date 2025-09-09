# frozen_string_literal: true

RSpec.describe AiRootShield::Analyzers::EmulatorDetector do
  let(:detector) { described_class.new }

  describe "#analyze" do
    context "with real Android device" do
      it "returns minimal emulator factors" do
        device_data = sample_android_device_data
        
        result = detector.analyze(device_data)
        
        # Allow some low-risk factors for realistic device data
        expect(result[:risk_score]).to be <= 15
      end
    end

    context "with Android emulator" do
      it "detects QEMU indicators" do
        device_data = sample_android_device_data
        device_data[:file_system][:suspicious_files] = ["/dev/socket/qemud", "/dev/qemu_pipe"]
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("EMULATOR_QEMU")
        expect(result[:risk_score]).to be > 10
      end

      it "detects Genymotion emulator" do
        device_data = sample_android_device_data
        device_data[:installed_packages] << { "name" => "com.google.android.launcher.layouts.genymotion" }
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("EMULATOR_GENYMOTION")
      end

      it "detects missing baseband" do
        device_data = sample_android_device_data
        device_data[:hardware_info][:baseband_version] = nil
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("MISSING_BASEBAND")
      end

      it "detects generic device model" do
        device_data = sample_android_device_data
        device_data[:hardware_info][:device_model] = "generic_x86"
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("EMULATOR_GENERIC_DEVICE")
      end
    end

    context "with iOS simulator" do
      it "detects iOS simulator" do
        device_data = sample_android_device_data
        device_data[:platform] = "ios"
        device_data[:hardware_info][:device_model] = "iPhone Simulator"
        
        result = detector.analyze(device_data)
        
        expect(result[:factors]).to include("SIMULATOR_IOS")
        expect(result[:risk_score]).to be > 15
      end
    end
  end
end
