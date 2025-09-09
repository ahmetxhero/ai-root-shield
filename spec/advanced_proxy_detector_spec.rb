# frozen_string_literal: true

require "spec_helper"
require "ai_root_shield/advanced_proxy_detector"

RSpec.describe AiRootShield::AdvancedProxyDetector do
  let(:detector) { described_class.new }
  let(:test_ip) { "192.168.1.100" }

  describe "#initialize" do
    it "creates detector with default configuration" do
      expect(detector).to be_instance_of(described_class)
    end

    it "accepts custom configuration" do
      custom_detector = described_class.new(
        enable_tor_detection: false,
        timeout: 10
      )
      expect(custom_detector).to be_instance_of(described_class)
    end
  end

  describe "#detect_proxy" do
    it "returns detection results structure" do
      result = detector.detect_proxy(test_ip)
      
      expect(result).to have_key(:ip_address)
      expect(result).to have_key(:timestamp)
      expect(result).to have_key(:proxy_detected)
      expect(result).to have_key(:proxy_types)
      expect(result).to have_key(:confidence_score)
      expect(result).to have_key(:indicators)
      expect(result).to have_key(:details)
      
      expect(result[:ip_address]).to eq(test_ip)
      expect(result[:proxy_types]).to be_an(Array)
      expect(result[:indicators]).to be_an(Array)
      expect(result[:confidence_score]).to be_a(Numeric)
    end

    it "detects no proxy for clean IP" do
      result = detector.detect_proxy(test_ip)
      
      expect(result[:proxy_detected]).to be false
      expect(result[:confidence_score]).to be <= 0.5
    end

    it "caches detection results" do
      first_result = detector.detect_proxy(test_ip)
      second_result = detector.detect_proxy(test_ip)
      
      expect(second_result[:cached]).to be true
      expect(first_result[:timestamp]).to eq(second_result[:timestamp])
    end
  end

  describe "#detect_tor_exit_node" do
    it "detects Tor indicators in hostname" do
      # Mock hostname resolution
      allow(Resolv).to receive(:getname).with(test_ip).and_return("tor-exit.example.com")
      
      result = detector.detect_proxy(test_ip)
      
      expect(result[:proxy_types]).to include("tor_exit_node")
      expect(result[:details][:tor][:detected]).to be true
    end

    it "handles DNS resolution errors gracefully" do
      allow(Resolv).to receive(:getname).with(test_ip).and_raise(Resolv::ResolvError)
      
      expect { detector.detect_proxy(test_ip) }.not_to raise_error
    end
  end

  describe "#detect_vpn_service" do
    it "detects VPN indicators in hostname" do
      allow(Resolv).to receive(:getname).with(test_ip).and_return("vpn-server.nordvpn.com")
      
      result = detector.detect_proxy(test_ip)
      
      expect(result[:proxy_types]).to include("vpn_service")
      expect(result[:details][:vpn][:detected]).to be true
    end

    it "identifies known VPN providers" do
      allow(Resolv).to receive(:getname).with(test_ip).and_return("server.expressvpn.com")
      
      result = detector.detect_proxy(test_ip)
      
      expect(result[:indicators]).to include(match(/known_vpn_provider.*expressvpn/))
    end
  end

  describe "#detect_mitm_appliance" do
    let(:mitm_data) do
      {
        certificates: [
          { issuer: "Blue Coat ProxySG" }
        ],
        http_headers: {
          "x-bluecoat-via" => "proxy.company.com"
        }
      }
    end

    it "detects MITM certificate issuers" do
      result = detector.detect_proxy(test_ip, mitm_data)
      
      expect(result[:proxy_types]).to include("mitm_appliance")
      expect(result[:details][:mitm][:detected]).to be true
      expect(result[:indicators]).to include(match(/mitm_certificate_issuer/))
    end

    it "detects proxy headers" do
      result = detector.detect_proxy(test_ip, mitm_data)
      
      expect(result[:indicators]).to include(match(/proxy_header_detected.*x-bluecoat-via/))
    end
  end

  describe "#detect_custom_dns" do
    let(:dns_data) do
      {
        dns_servers: ["8.8.8.8", "1.1.1.1", "192.168.1.1"],
        doh_enabled: true
      }
    end

    it "detects public DNS servers" do
      result = detector.detect_proxy(test_ip, dns_data)
      
      expect(result[:proxy_types]).to include("custom_dns")
      expect(result[:indicators]).to include(match(/public_dns_detected.*8\.8\.8\.8/))
      expect(result[:indicators]).to include(match(/public_dns_detected.*1\.1\.1\.1/))
    end

    it "detects encrypted DNS usage" do
      result = detector.detect_proxy(test_ip, dns_data)
      
      expect(result[:indicators]).to include("encrypted_dns_detected")
    end

    it "identifies privacy DNS servers" do
      privacy_dns_data = { dns_servers: ["94.140.14.14"] }
      result = detector.detect_proxy(test_ip, privacy_dns_data)
      
      expect(result[:indicators]).to include(match(/privacy_dns_detected/))
    end
  end

  describe "#detection_statistics" do
    before do
      detector.detect_proxy("192.168.1.1")
      detector.detect_proxy("192.168.1.2")
    end

    it "returns detection statistics" do
      stats = detector.detection_statistics
      
      expect(stats).to have_key(:total_detections)
      expect(stats).to have_key(:cache_hits)
      expect(stats).to have_key(:detection_types)
      expect(stats).to have_key(:average_confidence)
      expect(stats).to have_key(:last_detection)
      
      expect(stats[:total_detections]).to eq(2)
    end
  end

  describe "#clear_cache" do
    it "clears detection cache" do
      detector.detect_proxy(test_ip)
      expect(detector.detection_statistics[:total_detections]).to eq(1)
      
      detector.clear_cache
      expect(detector.detection_statistics[:total_detections]).to eq(0)
    end
  end

  describe "confidence scoring" do
    it "assigns higher confidence to multiple indicators" do
      # Mock multiple proxy indicators
      allow(Resolv).to receive(:getname).with(test_ip).and_return("tor-exit.vpn-server.com")
      
      mitm_data = {
        certificates: [{ issuer: "Blue Coat ProxySG" }],
        http_headers: { "x-bluecoat-via" => "proxy" }
      }
      
      result = detector.detect_proxy(test_ip, mitm_data)
      
      expect(result[:confidence_score]).to be > 0.7
      expect(result[:proxy_detected]).to be true
    end

    it "assigns lower confidence to single indicators" do
      dns_data = { dns_servers: ["8.8.8.8"] }
      result = detector.detect_proxy(test_ip, dns_data)
      
      expect(result[:confidence_score]).to be < 0.5
    end
  end

  describe "integration scenarios" do
    it "handles comprehensive proxy detection" do
      comprehensive_data = {
        certificates: [{ issuer: "Zscaler Root CA" }],
        http_headers: { "via" => "1.1 proxy.company.com" },
        dns_servers: ["8.8.8.8", "94.140.14.14"],
        doh_enabled: true
      }
      
      allow(Resolv).to receive(:getname).with(test_ip).and_return("vpn.nordvpn.com")
      
      result = detector.detect_proxy(test_ip, comprehensive_data)
      
      expect(result[:proxy_detected]).to be true
      expect(result[:proxy_types].size).to be >= 2
      expect(result[:confidence_score]).to be > 0.6
    end

    it "handles network errors gracefully" do
      # Mock the specific method that might raise errors
      allow(detector).to receive(:analyze_tor_network_characteristics).and_return([])
      allow(Resolv).to receive(:getname).and_raise(Resolv::ResolvError)
      
      expect { detector.detect_proxy(test_ip) }.not_to raise_error
      
      result = detector.detect_proxy(test_ip)
      expect(result).to have_key(:proxy_detected)
    end
  end
end
