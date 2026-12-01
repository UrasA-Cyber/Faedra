import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

void main() => runApp(const FaedraApp());

class FaedraApp extends StatelessWidget {
  const FaedraApp({super.key});

  @override
  Widget build(BuildContext context) {
    const accent = Color(0xFF39D6A0);
    return MaterialApp(
      title: 'Faedra Pro',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(seedColor: accent, brightness: Brightness.dark),
        scaffoldBackgroundColor: const Color(0xFF090B10),
        cardColor: const Color(0xFF121722),
        useMaterial3: true,
        inputDecorationTheme: const InputDecorationTheme(
          border: OutlineInputBorder(), filled: true, fillColor: Color(0xFF101520),
        ),
      ),
      home: const FaedraHome(),
    );
  }
}

class FaedraHome extends StatefulWidget {
  const FaedraHome({super.key});
  @override
  State<FaedraHome> createState() => _FaedraHomeState();
}

class _FaedraHomeState extends State<FaedraHome> {
  final _api = TextEditingController(text: 'http://127.0.0.1:8765');
  final _token = TextEditingController();
  final _target = TextEditingController();
  final _scope = TextEditingController();
  String _profile = 'quick';
  bool _authorized = false;
  bool _busy = false;
  String _message = 'API bağlantısı bekleniyor';
  List<Map<String, dynamic>> _scans = [];
  String _intelOutput = 'Intelligence tools are ready after connecting to the API.';
  Timer? _poller;

  @override
  void dispose() {
    _poller?.cancel();
    _api.dispose(); _token.dispose(); _target.dispose(); _scope.dispose();
    super.dispose();
  }

  Uri _uri(String path) {
    final base = _api.text.trim().replaceAll(RegExp(r'/+$'), '');
    return Uri.parse('$base$path');
  }

  Map<String, String> get _headers => {
    'Content-Type': 'application/json',
    if (_token.text.trim().isNotEmpty) 'Authorization': 'Bearer ${_token.text.trim()}',
  };

  Future<void> _checkApi() async {
    try {
      final response = await http.get(_uri('/api/health')).timeout(const Duration(seconds: 8));
      if (response.statusCode != 200) throw Exception('HTTP ${response.statusCode}');
      setState(() => _message = 'Faedra API bağlantısı aktif');
      await _refreshScans();
    } catch (e) {
      setState(() => _message = 'Bağlantı kurulamadı: $e');
    }
  }

  Future<void> _refreshScans() async {
    try {
      final response = await http.get(_uri('/api/scans'), headers: _headers)
          .timeout(const Duration(seconds: 10));
      if (response.statusCode != 200) throw Exception('HTTP ${response.statusCode}: ${response.body}');
      final data = jsonDecode(response.body) as List<dynamic>;
      if (!mounted) return;
      setState(() => _scans = data.cast<Map<String, dynamic>>());
    } catch (e) {
      if (mounted) setState(() => _message = 'Tarama geçmişi alınamadı: $e');
    }
  }


  Future<void> _loadIntelligence(String path, String title) async {
    try {
      final response = await http.get(_uri(path), headers: _headers).timeout(const Duration(seconds: 12));
      if (response.statusCode != 200) throw Exception('HTTP ${response.statusCode}: ${response.body}');
      final decoded = jsonDecode(response.body);
      if (!mounted) return;
      setState(() => _intelOutput = '$title\n${JsonEncoder.withIndent("  ").convert(decoded)}');
    } catch (e) {
      if (mounted) setState(() => _intelOutput = '$title failed: $e');
    }
  }

  String _targetHost(String value) {
    final candidate = value.contains('://') ? value : 'https://$value';
    return Uri.parse(candidate).host.toLowerCase();
  }

  Future<void> _startScan() async {
    if (_busy) return;
    final target = _target.text.trim();
    if (target.isEmpty || !_authorized) {
      setState(() => _message = 'Hedef ve yetki onayı zorunludur.');
      return;
    }
    try {
      final host = _targetHost(target);
      final entries = _scope.text.trim().isEmpty
          ? [host]
          : _scope.text.split(RegExp(r'[\s,;]+')).map((e) => e.trim().toLowerCase())
              .where((e) => e.isNotEmpty).toList();
      final allowedDomains = entries.where((e) => e.startsWith('*.')).toList();
      final allowedIps = entries.where((e) => RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$').hasMatch(e) || e.contains(':')).toList();
      final allowedHosts = entries.where((e) => !allowedDomains.contains(e) && !allowedIps.contains(e)).toList();
      setState(() { _busy = true; _message = 'Tarama kuyruğa alınıyor…'; });
      final response = await http.post(
        _uri('/api/scans'), headers: _headers,
        body: jsonEncode({
          'target': target,
          'profile': _profile,
          'safe_mode': true,
          'authorization_confirmed': true,
          'scope': {'name': 'Faedra Mobile Scope', 'allow': {
            'hosts': allowedHosts, 'domains': allowedDomains, 'ips': allowedIps,
          }},
        }),
      ).timeout(const Duration(seconds: 15));
      if (response.statusCode != 202) throw Exception('${response.statusCode}: ${response.body}');
      final result = jsonDecode(response.body) as Map<String, dynamic>;
      setState(() => _message = 'Tarama başlatıldı: ${result['id']}');
      await _refreshScans();
      _poller?.cancel();
      _poller = Timer.periodic(const Duration(seconds: 3), (_) => _refreshScans());
    } catch (e) {
      setState(() => _message = 'Tarama başlatılamadı: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _showScanDetails(String id) async {
    try {
      final response = await http.get(_uri('/api/scans/$id'), headers: _headers)
          .timeout(const Duration(seconds: 10));
      if (response.statusCode != 200) throw Exception('HTTP ${response.statusCode}: ${response.body}');
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final result = data['result'] as Map<String, dynamic>?;
      final summary = result?['summary'] as Map<String, dynamic>? ?? {};
      final moduleResults = (result?['results'] as List<dynamic>? ?? []);
      final findings = moduleResults
          .whereType<Map<String, dynamic>>()
          .expand((module) => (module['findings'] as List<dynamic>? ?? []))
          .whereType<Map<String, dynamic>>()
          .toList();
      if (!mounted) return;
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        builder: (context) => SafeArea(
          child: DraggableScrollableSheet(
            expand: false,
            initialChildSize: 0.78,
            builder: (context, controller) => ListView(
              controller: controller,
              padding: const EdgeInsets.all(18),
              children: [
                Text('Scan ${data['id']}', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                Text('Target: ${data['target']}'),
                Text('Status: ${data['status']}'),
                if (data['error'] != null) Text('Error: ${data['error']}', style: const TextStyle(color: Colors.redAccent)),
                const Divider(height: 24),
                Text('Assets: ${summary['total_assets'] ?? 0} · Findings: ${summary['total_findings'] ?? 0}'),
                const SizedBox(height: 12),
                const Text('Findings', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 17)),
                if (findings.isEmpty) const Padding(
                  padding: EdgeInsets.symmetric(vertical: 16),
                  child: Text('No findings returned yet. This does not prove the target is secure.'),
                ),
                ...findings.map((finding) => Card(
                  child: ListTile(
                    title: Text('${finding['title'] ?? 'Untitled finding'}'),
                    subtitle: Text('${finding['severity'] ?? 'unknown'} · ${finding['status'] ?? 'unverified'}\n${finding['description'] ?? ''}'),
                    isThreeLine: true,
                  ),
                )),
              ],
            ),
          ),
        ),
      );
    } catch (e) {
      if (mounted) setState(() => _message = 'Scan detail could not be loaded: $e');
    }
  }

  Color _statusColor(String status) => switch (status) {
    'completed' => Colors.greenAccent,
    'failed' => Colors.redAccent,
    'running' => Colors.amberAccent,
    _ => Colors.blueGrey,
  };

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Row(children: [Icon(Icons.shield_outlined), SizedBox(width: 10), Text('FAEDRA PRO')]),
        actions: [IconButton(onPressed: _checkApi, icon: const Icon(Icons.refresh), tooltip: 'Yenile')],
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 980),
          child: ListView(padding: const EdgeInsets.all(18), children: [
            _header(),
            const SizedBox(height: 18),
            _connectionCard(),
            const SizedBox(height: 14),
            _scanCard(),
            const SizedBox(height: 14),
            _historyCard(),
            const SizedBox(height: 14),
            _intelligenceCard(),
            const SizedBox(height: 18),
            const Text('Uras AKAS | urasakas.com', textAlign: TextAlign.center,
              style: TextStyle(color: Colors.white38, letterSpacing: 1.1)),
          ]),
        ),
      ),
    );
  }

  Widget _header() => Card(
    child: Padding(padding: const EdgeInsets.all(20), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('Security Operations Console', style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
      const SizedBox(height: 6),
      const Text('Scope-first assessment · Evidence-led findings · Unified CLI and mobile control'),
      const SizedBox(height: 12),
      Text(_message, style: const TextStyle(color: Colors.purpleAccent)),
    ])),
  );

  Widget _connectionCard() => Card(
    child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('API Connection', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
      const SizedBox(height: 12),
      TextField(controller: _api, decoration: const InputDecoration(labelText: 'API Base URL', hintText: 'http://192.168.1.10:8765')),
      const SizedBox(height: 10),
      TextField(controller: _token, obscureText: true, decoration: const InputDecoration(labelText: 'API Token (if configured)')),
      const SizedBox(height: 10),
      Align(alignment: Alignment.centerRight, child: FilledButton.tonal(onPressed: _checkApi, child: const Text('Connect'))),
      const SizedBox(height: 4),
      const Text('For a phone, use the server computer’s LAN IP—not 127.0.0.1. Configure a token and TLS before exposing the API beyond localhost.',
        style: TextStyle(color: Colors.white54, fontSize: 12)),
    ])),
  );

  Widget _scanCard() => Card(
    child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('New Authorized Scan', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
      const SizedBox(height: 12),
      TextField(controller: _target, decoration: const InputDecoration(labelText: 'Target domain / IP / URL')),
      const SizedBox(height: 10),
      TextField(controller: _scope, maxLines: 2, decoration: const InputDecoration(
        labelText: 'Additional allowed hosts (optional)', hintText: 'api.example.com, *.example.com')),
      const SizedBox(height: 10),
      DropdownButtonFormField<String>(value: _profile, decoration: const InputDecoration(labelText: 'Scan profile'),
        items: const [
          DropdownMenuItem(value: 'quick', child: Text('Quick / Passive-first')),
          DropdownMenuItem(value: 'bugbounty', child: Text('Bug Bounty / Safe mode')),
          DropdownMenuItem(value: 'deep', child: Text('Deep / Safe mode enforced by client')),
          DropdownMenuItem(value: 'monitor', child: Text('Monitor')),
        ], onChanged: (value) { if (value != null) setState(() => _profile = value); }),
      CheckboxListTile(value: _authorized, contentPadding: EdgeInsets.zero,
        onChanged: (value) => setState(() => _authorized = value ?? false),
        title: const Text('I own this target or have explicit authorization to assess it.'),
        controlAffinity: ListTileControlAffinity.leading),
      SizedBox(width: double.infinity, child: FilledButton.icon(
        onPressed: _busy ? null : _startScan,
        icon: _busy ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.play_arrow),
        label: Text(_busy ? 'Starting…' : 'Start Safe Scan'))),
    ])),
  );

  Widget _intelligenceCard() => Card(
    child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('Faedra Intelligence', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
      const SizedBox(height: 8),
      Wrap(spacing: 8, runSpacing: 8, children: [
        OutlinedButton.icon(onPressed: () => _loadIntelligence('/api/diagnostics', 'Diagnostics'), icon: const Icon(Icons.health_and_safety), label: const Text('Diagnostics')),
        OutlinedButton.icon(onPressed: () => _loadIntelligence('/api/intelligence/remediation-plan', 'Remediation plan'), icon: const Icon(Icons.build_circle_outlined), label: const Text('Remediation')),
        OutlinedButton.icon(onPressed: () => _loadIntelligence('/api/intelligence/threat-correlation', 'Threat correlation'), icon: const Icon(Icons.policy_outlined), label: const Text('Threat intel')),
        OutlinedButton.icon(onPressed: () => _loadIntelligence('/api/lab/scenarios', 'Purple Team Lab catalogue'), icon: const Icon(Icons.science_outlined), label: const Text('Local lab')),
      ]),
      const SizedBox(height: 12),
      Container(width: double.infinity, constraints: const BoxConstraints(maxHeight: 240), padding: const EdgeInsets.all(12), decoration: BoxDecoration(color: Colors.black26, borderRadius: BorderRadius.circular(12)), child: SingleChildScrollView(child: SelectableText(_intelOutput, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')))),
    ])),
  );

  Widget _historyCard() => Card(
    child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
        const Text('Recent Scans', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600)),
        IconButton(onPressed: _refreshScans, icon: const Icon(Icons.sync)),
      ]),
      if (_scans.isEmpty) const Padding(padding: EdgeInsets.all(16), child: Text('No scans available yet.', style: TextStyle(color: Colors.white54))),
      ..._scans.map((scan) => ListTile(
        contentPadding: EdgeInsets.zero,
        leading: const Icon(Icons.radar),
        title: Text('${scan['target'] ?? 'Unknown target'}', maxLines: 1, overflow: TextOverflow.ellipsis),
        subtitle: Text('${scan['profile'] ?? ''} · ${scan['id'] ?? ''}', maxLines: 1, overflow: TextOverflow.ellipsis),
        trailing: Text('${scan['status'] ?? 'unknown'}', style: TextStyle(color: _statusColor('${scan['status']}'))),
        onTap: () => _showScanDetails('${scan['id']}'),
      )),
    ])),
  );
}
