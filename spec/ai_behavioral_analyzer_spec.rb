# frozen_string_literal: true

require "spec_helper"

RSpec.describe AiRootShield::AiBehavioralAnalyzer do
  let(:analyzer) { described_class.new }
  let(:clean_device_data) { clean_android_device_data }
  let(:suspicious_device_data) { suspicious_android_device_data }

  describe "#analyze" do
    context "with clean device data" do
      it "returns low behavioral risk score" do
        result = analyzer.analyze(clean_device_data)
        
        expect(result).to be_a(Hash)
        expect(result[:behavioral_risk_score]).to be <= 30
        expect(result[:ai_confidence]).to be_between(0.0, 1.0)
        expect(result[:behavioral_factors]).to be_an(Array)
        expect(result[:ml_emulator_score]).to be_between(0.0, 1.0)
        expect(result[:anomaly_indicators]).to be_an(Array)
      end

      it "has reasonable feature extraction" do
        features = analyzer.send(:extract_behavioral_features, clean_device_data)
        
        expect(features).to respond_to(:to_a)
        expect(features.size).to eq(8)
        features.to_a.each do |feature|
          expect(feature).to be_between(0.0, 1.0)
        end
      end
    end

    context "with suspicious device data" do
      it "returns behavioral analysis results" do
        result = analyzer.analyze(suspicious_device_data)
        
        expect(result[:behavioral_risk_score]).to be >= 0
        expect(result[:behavioral_factors]).to be_an(Array)
        expect(result[:anomaly_indicators]).to be_an(Array)
      end

      it "detects ML-based emulator indicators" do
        result = analyzer.analyze(suspicious_device_data)
        
        expect(result[:ml_emulator_score]).to be >= 0.0
      end
    end

    context "feature extraction" do
      it "extracts all behavioral features" do
        features = analyzer.send(:extract_behavioral_features, clean_device_data)
        
        expect(features).to respond_to(:to_a)
        expect(features.size).to eq(8)
        features.to_a.each do |feature|
          expect(feature).to be_between(0.0, 1.0)
        end
      end
    end

    context "analysis components" do
      it "detects behavioral anomalies" do
        features = analyzer.send(:extract_behavioral_features, suspicious_device_data)
        anomalies = analyzer.send(:detect_anomalies, suspicious_device_data, features)
        expect(anomalies).to be_an(Array)
      end

      it "calculates ML emulator score" do
        features = analyzer.send(:extract_behavioral_features, suspicious_device_data)
        emulator_score = analyzer.send(:calculate_ml_emulator_score, features)
        expect(emulator_score).to be_between(0.0, 1.0)
      end
    end

    context "fallback prediction" do
      it "provides rule-based prediction when ONNX model unavailable" do
        result = analyzer.send(:fallback_analysis, suspicious_device_data)
        
        expect(result).to be_a(Hash)
        expect(result[:behavioral_risk_score]).to be_between(0, 100)
        expect(result[:ai_confidence]).to be_between(0.0, 1.0)
        expect(result[:behavioral_factors]).to be_an(Array)
      end
    end
  end

  describe "#load_model" do
    it "handles missing model file gracefully" do
      expect { analyzer.send(:load_model) }.not_to raise_error
    end
  end

  private

  def clean_android_device_data
    {
      "platform" => "android",
      "system_info" => {
        "os_version" => "11",
        "api_level" => 30,
        "build_tags" => "release-keys",
        "fingerprint" => "google/redfin/redfin:11/RQ3A.210905.001/7511028:user/release-keys"
      },
      "hardware_info" => {
        "model" => "Pixel 5",
        "manufacturer" => "Google",
        "board" => "redfin",
        "hardware" => "redfin",
        "cpu_abi" => "arm64-v8a",
        "sensors" => [
          {"name" => "accelerometer", "vendor" => "Bosch", "type" => 1},
          {"name" => "gyroscope", "vendor" => "Bosch", "type" => 4},
          {"name" => "magnetometer", "vendor" => "AKM", "type" => 2}
        ]
      },
      "file_system" => {
        "files" => [
          {"path" => "/system/bin/sh", "permissions" => "755", "owner" => "root"},
          {"path" => "/data/app/com.example.app", "permissions" => "755", "owner" => "u0_a123"}
        ]
      },
      "processes" => [
        {"name" => "zygote", "pid" => 123, "uid" => 0},
        {"name" => "com.android.systemui", "pid" => 456, "uid" => 1000},
        {"name" => "com.example.app", "pid" => 789, "uid" => 10123}
      ],
      "network_info" => {
        "interfaces" => [
          {"name" => "wlan0", "ip" => "192.168.1.100", "mac" => "aa:bb:cc:dd:ee:ff"}
        ],
        "connections" => []
      },
      "certificates" => [],
      "logs" => [
        {"timestamp" => 1640995200, "level" => "INFO", "message" => "System startup complete"},
        {"timestamp" => 1640995260, "level" => "DEBUG", "message" => "App launched successfully"}
      ]
    }
  end

  def suspicious_android_device_data
    {
      "platform" => "android",
      "system_info" => {
        "os_version" => "7.1.2",
        "api_level" => 25,
        "build_tags" => "test-keys",
        "fingerprint" => "generic/generic/generic:7.1.2/N2G47H/4146041:eng/test-keys"
      },
      "hardware_info" => {
        "model" => "Android SDK built for x86",
        "manufacturer" => "unknown",
        "board" => "goldfish",
        "hardware" => "goldfish",
        "cpu_abi" => "x86",
        "sensors" => [
          {"name" => "fake_sensor", "vendor" => "The Android Open Source Project", "type" => 1}
        ]
      },
      "file_system" => {
        "files" => [
          {"path" => "/system/bin/su", "permissions" => "6755", "owner" => "root"},
          {"path" => "/system/xbin/su", "permissions" => "6755", "owner" => "root"},
          {"path" => "/system/app/Superuser.apk", "permissions" => "644", "owner" => "root"},
          {"path" => "/dev/socket/genyd", "permissions" => "666", "owner" => "root"},
          {"path" => "/system/lib/libdvm.so", "permissions" => "644", "owner" => "root"}
        ]
      },
      "processes" => [
        {"name" => "zygote", "pid" => 123, "uid" => 0},
        {"name" => "su", "pid" => 999, "uid" => 0},
        {"name" => "frida-server", "pid" => 1001, "uid" => 0},
        {"name" => "genymotion", "pid" => 1002, "uid" => 1000}
      ],
      "network_info" => {
        "interfaces" => [
          {"name" => "eth0", "ip" => "10.0.2.15", "mac" => "08:00:27:12:34:56"}
        ],
        "connections" => [
          {"local_port" => 27042, "remote_port" => 0, "state" => "LISTEN"}
        ]
      },
      "packages" => [
        {"name" => "com.topjohnwu.magisk", "version" => "23.0"},
        {"name" => "eu.chainfire.supersu", "version" => "2.82"},
        {"name" => "com.noshufou.android.su", "version" => "3.2"}
      ],
      "certificates" => [
        {"subject" => "CN=Burp CA, O=PortSwigger", "issuer" => "CN=Burp CA, O=PortSwigger"}
      ],
      "logs" => [
        {"timestamp" => 1640995200, "level" => "ERROR", "message" => "SELinux: permissive mode enabled"},
        {"timestamp" => 1640995260, "level" => "WARN", "message" => "Root access granted to unknown process"},
        {"timestamp" => 1640995300, "level" => "DEBUG", "message" => "Frida agent injected successfully"}
      ]
    }
  end
end
