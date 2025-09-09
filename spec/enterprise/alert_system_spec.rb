# frozen_string_literal: true

require 'spec_helper'
require 'webmock/rspec'
require 'ai_root_shield/enterprise/alert_system'

WebMock.disable_net_connect!(allow_localhost: true)

RSpec.describe AiRootShield::Enterprise::AlertSystem do
  let(:alert_system) { described_class.new }
  let(:custom_system) do
    described_class.new({
      enabled_channels: ['syslog', 'webhook'],
      rate_limit: { max_alerts: 5, time_window: 60 },
      syslog: { facility: 'local0', severity: 'info' }
    })
  end

  describe '#initialize' do
    it 'initializes with default configuration' do
      expect(alert_system.instance_variable_get(:@config)[:enabled_channels]).to include('syslog')
      expect(alert_system.instance_variable_get(:@alert_history)).to be_empty
    end

    it 'accepts custom configuration' do
      config = custom_system.instance_variable_get(:@config)
      expect(config[:rate_limit][:max_alerts]).to eq(5)
      expect(config[:syslog][:facility]).to eq('local0')
    end
  end

  describe '#send_alert' do
    let(:security_alert) do
      {
        type: 'security_incident',
        severity: 'high',
        title: 'Root Detection Alert',
        message: 'Root access detected on device TEST-001',
        device_id: 'TEST-001',
        risk_score: 85,
        factors: ['ROOT_DETECTED', 'DEBUGGING_DETECTED'],
        timestamp: Time.now.utc.iso8601
      }
    end

    let(:compliance_alert) do
      {
        type: 'compliance_violation',
        severity: 'critical',
        title: 'PCI DSS Compliance Violation',
        message: 'Device fails PCI DSS requirements',
        device_id: 'PAYMENT-001',
        policy: 'fintech',
        violations: ['CRITICAL_RISK_THRESHOLD_EXCEEDED'],
        timestamp: Time.now.utc.iso8601
      }
    end

    it 'sends alerts to enabled channels' do
      result = alert_system.send_alert(security_alert)
      
      expect(result[:success]).to be true
      expect(result[:channels_notified]).to include('syslog')
    end

    it 'handles different alert types' do
      security_result = alert_system.send_alert(security_alert)
      compliance_result = alert_system.send_alert(compliance_alert)

      expect(security_result[:success]).to be true
      expect(compliance_result[:success]).to be true
      expect(security_result[:alert_id]).not_to eq(compliance_result[:alert_id])
    end

    it 'respects rate limiting' do
      # Send alerts up to the limit
      6.times do |i|
        alert = security_alert.merge(device_id: "DEVICE-#{i}")
        alert_system.send_alert(alert)
      end

      # Next alert should be rate limited
      result = alert_system.send_alert(security_alert.merge(device_id: 'RATE-LIMITED'))
      expect(result[:rate_limited]).to be true
    end

    it 'formats alerts appropriately for each channel' do
      webhook_system = described_class.new({
        enabled_channels: ['webhook'],
        webhook: { url: 'https://example.com/webhook' }
      })

      allow(webhook_system).to receive(:send_webhook_alert).and_return({ success: true })
      
      result = webhook_system.send_alert(security_alert)
      expect(result[:success]).to be true
    end
  end

  describe '#send_syslog_alert' do
    it 'formats syslog messages correctly' do
      expect(alert_system).to receive(:write_syslog).with(
        hash_including(
          facility: 'local1',
          severity: 'warning',
          message: include('Root Detection Alert')
        )
      )

      alert_system.send(:send_syslog_alert, {
        severity: 'high',
        title: 'Root Detection Alert',
        message: 'Test message'
      })
    end

    it 'maps severity levels correctly' do
      test_cases = [
        { severity: 'low', expected_syslog: 'info' },
        { severity: 'medium', expected_syslog: 'notice' },
        { severity: 'high', expected_syslog: 'warning' },
        { severity: 'critical', expected_syslog: 'err' }
      ]

      test_cases.each do |test_case|
        expect(alert_system).to receive(:write_syslog).with(
          hash_including(severity: test_case[:expected_syslog])
        )

        alert_system.send(:send_syslog_alert, {
          severity: test_case[:severity],
          title: 'Test Alert',
          message: 'Test message'
        })
      end
    end
  end

  describe '#send_webhook_alert' do
    let(:webhook_system) do
      described_class.new({
        enabled_channels: ['webhook'],
        webhook: {
          url: 'https://api.example.com/alerts',
          headers: { 'Authorization' => 'Bearer token123' },
          timeout: 10
        }
      })
    end

    it 'sends HTTP POST request with correct payload' do
      stub_request(:post, 'https://api.example.com/alerts')
        .with(
          body: hash_including('type', 'severity', 'title', 'message'),
          headers: { 'Authorization' => 'Bearer token123' }
        )
        .to_return(status: 200, body: '{"success": true}')

      result = webhook_system.send(:send_webhook_alert, {
        type: 'security_incident',
        severity: 'high',
        title: 'Test Alert',
        message: 'Test webhook message'
      })

      expect(result[:success]).to be true
    end

    it 'handles webhook failures gracefully' do
      stub_request(:post, 'https://api.example.com/alerts')
        .to_return(status: 500, body: 'Internal Server Error')

      result = webhook_system.send(:send_webhook_alert, {
        type: 'test',
        title: 'Test Alert',
        message: 'Test message'
      })

      expect(result[:success]).to be false
      expect(result[:error]).to include('HTTP 500')
    end

    it 'retries failed requests' do
      stub_request(:post, 'https://api.example.com/alerts')
        .to_return({ status: 500 }, { status: 200, body: '{"success": true}' })

      result = webhook_system.send(:send_webhook_alert, {
        type: 'test',
        title: 'Retry Test',
        message: 'Test retry logic'
      })

      expect(result[:success]).to be true
      expect(result[:retry_count]).to eq(1)
    end
  end

  describe '#send_slack_alert' do
    let(:slack_system) do
      described_class.new({
        enabled_channels: ['slack'],
        slack: {
          webhook_url: 'https://hooks.slack.com/services/TEST/WEBHOOK/URL',
          channel: '#security-alerts',
          username: 'AI Root Shield'
        }
      })
    end

    it 'formats Slack messages with rich formatting' do
      stub_request(:post, 'https://hooks.slack.com/services/TEST/WEBHOOK/URL')
        .with(body: hash_including('attachments'))
        .to_return(status: 200, body: 'ok')

      result = slack_system.send(:send_slack_alert, {
        type: 'security_incident',
        severity: 'critical',
        title: 'Critical Security Alert',
        message: 'Immediate attention required',
        device_id: 'CRITICAL-001',
        risk_score: 95
      })

      expect(result[:success]).to be true
    end

    it 'uses appropriate colors for different severities' do
      severity_colors = {
        'low' => 'good',
        'medium' => 'warning', 
        'high' => 'warning',
        'critical' => 'danger'
      }

      severity_colors.each do |severity, expected_color|
        stub_request(:post, 'https://hooks.slack.com/services/TEST/WEBHOOK/URL')
          .with(body: hash_including('attachments' => array_including(
            hash_including('color' => expected_color)
          )))
          .to_return(status: 200, body: 'ok')

        slack_system.send(:send_slack_alert, {
          severity: severity,
          title: "#{severity.capitalize} Alert",
          message: 'Test message'
        })
      end
    end
  end

  describe '#send_teams_alert' do
    let(:teams_system) do
      described_class.new({
        enabled_channels: ['teams'],
        teams: {
          webhook_url: 'https://outlook.office.com/webhook/test-webhook-url'
        }
      })
    end

    it 'formats Microsoft Teams messages correctly' do
      stub_request(:post, 'https://outlook.office.com/webhook/test-webhook-url')
        .with(body: hash_including('@type', 'summary', 'sections'))
        .to_return(status: 200, body: '1')

      result = teams_system.send(:send_teams_alert, {
        type: 'compliance_violation',
        severity: 'high',
        title: 'Compliance Alert',
        message: 'Policy violation detected',
        device_id: 'TEAMS-001'
      })

      expect(result[:success]).to be true
    end
  end

  describe '#get_alert_history' do
    before do
      3.times do |i|
        alert_system.send_alert({
          type: 'security_incident',
          severity: 'medium',
          title: "Test Alert #{i}",
          message: "Test message #{i}",
          device_id: "TEST-#{i}"
        })
      end
    end

    it 'returns alert history' do
      history = alert_system.get_alert_history

      expect(history.length).to eq(3)
      expect(history.first).to include(:alert_id, :timestamp, :type, :severity)
    end

    it 'filters history by severity' do
      # Add a critical alert
      alert_system.send_alert({
        type: 'security_incident',
        severity: 'critical',
        title: 'Critical Alert',
        message: 'Critical message',
        device_id: 'CRITICAL-TEST'
      })

      critical_alerts = alert_system.get_alert_history(severity: 'critical')
      expect(critical_alerts.length).to eq(1)
      expect(critical_alerts.first[:severity]).to eq('critical')
    end

    it 'filters history by time range' do
      since = Time.now - 3600 # 1 hour ago
      recent_alerts = alert_system.get_alert_history(since: since)

      expect(recent_alerts.length).to eq(3)
      recent_alerts.each do |alert|
        expect(Time.parse(alert[:timestamp])).to be > since
      end
    end
  end

  describe '#get_alert_statistics' do
    before do
      # Generate diverse alert data
      alert_types = [
        { type: 'security_incident', severity: 'high' },
        { type: 'security_incident', severity: 'medium' },
        { type: 'compliance_violation', severity: 'critical' },
        { type: 'system_health', severity: 'low' },
        { type: 'security_incident', severity: 'high' }
      ]

      alert_types.each_with_index do |alert_data, i|
        alert_system.send_alert(alert_data.merge({
          title: "Test Alert #{i}",
          message: "Test message #{i}",
          device_id: "STATS-#{i}"
        }))
      end
    end

    it 'provides comprehensive statistics' do
      stats = alert_system.get_alert_statistics

      expect(stats).to include(:total_alerts)
      expect(stats).to include(:alerts_by_severity)
      expect(stats).to include(:alerts_by_type)
      expect(stats).to include(:alerts_by_channel)
      expect(stats[:total_alerts]).to eq(5)
    end

    it 'breaks down alerts by severity' do
      stats = alert_system.get_alert_statistics
      severity_breakdown = stats[:alerts_by_severity]

      expect(severity_breakdown['high']).to eq(2)
      expect(severity_breakdown['medium']).to eq(1)
      expect(severity_breakdown['critical']).to eq(1)
      expect(severity_breakdown['low']).to eq(1)
    end

    it 'breaks down alerts by type' do
      stats = alert_system.get_alert_statistics
      type_breakdown = stats[:alerts_by_type]

      expect(type_breakdown['security_incident']).to eq(3)
      expect(type_breakdown['compliance_violation']).to eq(1)
      expect(type_breakdown['system_health']).to eq(1)
    end
  end

  describe 'rate limiting' do
    let(:rate_limited_system) do
      described_class.new({
        rate_limit: { max_alerts: 2, time_window: 60 }
      })
    end

    it 'enforces rate limits per time window' do
      # Send alerts up to limit
      2.times do |i|
        result = rate_limited_system.send_alert({
          type: 'test',
          title: "Rate Test #{i}",
          message: 'Rate limit test'
        })
        expect(result[:success]).to be true
      end

      # Next alert should be rate limited
      result = rate_limited_system.send_alert({
        type: 'test',
        title: 'Rate Limited Alert',
        message: 'This should be rate limited'
      })

      expect(result[:rate_limited]).to be true
      expect(result[:success]).to be false
    end

    it 'resets rate limit after time window' do
      # Mock time to test window reset
      allow(Time).to receive(:now).and_return(Time.now)

      # Fill up the rate limit
      2.times { rate_limited_system.send_alert({ type: 'test', title: 'Test' }) }

      # Advance time beyond the window
      allow(Time).to receive(:now).and_return(Time.now + 61)

      # Should be able to send alerts again
      result = rate_limited_system.send_alert({
        type: 'test',
        title: 'After Window Reset',
        message: 'Should work after time window'
      })

      expect(result[:success]).to be true
    end
  end

  describe 'error handling' do
    it 'handles missing alert data gracefully' do
      result = alert_system.send_alert({})
      
      expect(result[:success]).to be false
      expect(result[:error]).to include('Missing required')
    end

    it 'continues with other channels if one fails' do
      multi_channel_system = described_class.new({
        enabled_channels: ['syslog', 'webhook'],
        webhook: { url: 'https://invalid-url-that-will-fail.com' }
      })

      # Mock syslog to succeed, webhook will fail
      allow(multi_channel_system).to receive(:send_syslog_alert).and_return({ success: true })

      result = multi_channel_system.send_alert({
        type: 'test',
        title: 'Multi-channel Test',
        message: 'Testing partial failure'
      })

      expect(result[:success]).to be true
      expect(result[:channels_notified]).to include('syslog')
      expect(result[:failed_channels]).to include('webhook')
    end
  end

  describe 'configuration validation' do
    it 'validates webhook configuration' do
      expect {
        described_class.new({
          enabled_channels: ['webhook'],
          webhook: { url: 'invalid-url' }
        })
      }.to raise_error(ArgumentError, /Invalid webhook URL/)
    end

    it 'validates Slack configuration' do
      expect {
        described_class.new({
          enabled_channels: ['slack'],
          slack: { webhook_url: 'not-a-slack-webhook' }
        })
      }.to raise_error(ArgumentError, /Invalid Slack webhook/)
    end
  end
end
