import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:path/path.dart' as path;

import '../core/dataflash_parser.dart';
import '../core/secure_log_verifier.dart';

final GoRouter appRouter = GoRouter(
  routes: <RouteBase>[
    GoRoute(
      path: '/',
      name: 'home',
      builder: (BuildContext context, GoRouterState state) =>
          const FirmGuardHomePage(),
    ),
  ],
);

class FirmGuardHomePage extends StatefulWidget {
  const FirmGuardHomePage({super.key});

  @override
  State<FirmGuardHomePage> createState() => _FirmGuardHomePageState();
}

class _FirmGuardHomePageState extends State<FirmGuardHomePage> {
  final PublicKeyLoader _keyLoader = const PublicKeyLoader();

  Uint8List? _logBytes;
  Uint8List? _publicKeyBytes;
  String? _logName;
  String? _keyName;
  SecureLogReport? _report;
  DataFlashLog? _analysis;
  String? _message;
  bool _busy = false;
  int _pageIndex = 0;
  int _analysisJob = 0;

  @override
  void initState() {
    super.initState();
    _loadBundledDefaults();
  }

  Future<void> _loadBundledDefaults() async {
    setState(() {
      _busy = true;
      _message = 'Loading bundled secure log and public key...';
    });

    try {
      final ByteData logData = await rootBundle.load('00000001.BIN');
      final ByteData keyData =
          await rootBundle.load('assets/keys/SN-01_log_public.bin');
      _logBytes = logData.buffer.asUint8List();
      _publicKeyBytes = _keyLoader.load(keyData.buffer.asUint8List());
      _logName = '00000001.BIN';
      _keyName = 'SN-01_log_public.bin';
      await _runVerification();
    } catch (error) {
      setState(() {
        _message = 'Could not load bundled defaults: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  Future<void> _pickLog() async {
    try {
      final XFile? selectedFile = await openFile(
        acceptedTypeGroups: const <XTypeGroup>[
          XTypeGroup(
            label: 'Secure log files',
            extensions: <String>['BIN', 'bin', 'log'],
          ),
        ],
      );
      final String? selectedPath = selectedFile?.path;
      if (selectedPath == null) {
        return;
      }

      setState(() {
        _busy = true;
        _message = 'Reading ${path.basename(selectedPath)}...';
        _report = null;
        _analysis = null;
      });

      _logBytes = await File(selectedPath).readAsBytes();
      _logName = path.basename(selectedPath);
      await _runVerification();
    } catch (error) {
      setState(() {
        _message = 'Could not read log: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  Future<void> _pickPublicKey() async {
    try {
      final XFile? selectedFile = await openFile(
        acceptedTypeGroups: const <XTypeGroup>[
          XTypeGroup(
            label: 'Public key files',
            extensions: <String>['bin', 'dat', 'pub', 'key', 'txt'],
          ),
        ],
      );
      final String? selectedPath = selectedFile?.path;
      if (selectedPath == null) {
        return;
      }

      setState(() {
        _busy = true;
        _message = 'Reading ${path.basename(selectedPath)}...';
      });

      _publicKeyBytes = _keyLoader.load(await File(selectedPath).readAsBytes());
      _keyName = path.basename(selectedPath);
      await _runVerification();
    } catch (error) {
      setState(() {
        _message = 'Could not load public key: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  Future<void> _runVerification() async {
    final Uint8List? logBytes = _logBytes;
    if (logBytes == null) {
      setState(() {
        _message = 'Select a secure .BIN log to verify.';
      });
      return;
    }

    final int job = ++_analysisJob;
    setState(() {
      _busy = true;
      _message = 'Verifying and decoding ${_logName ?? 'log'}...';
    });

    final _LogWorkResult result = await compute(
      _verifyAndParseLog,
      _LogWorkRequest(
        data: logBytes,
        publicKeyBytes: _publicKeyBytes,
        fileName: _logName ?? 'log',
      ),
    );

    if (!mounted || job != _analysisJob) {
      return;
    }
    setState(() {
      _report = result.report;
      _analysis = result.analysis;
      _message = result.report.summary;
      _busy = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;

    return Scaffold(
      appBar: AppBar(
        title: const Text('FirmGuard Log Analyser'),
        actions: <Widget>[
          IconButton(
            tooltip: 'Reload bundled files',
            onPressed: _busy ? null : _loadBundledDefaults,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: SafeArea(
        child: Row(
          children: <Widget>[
            NavigationRail(
              selectedIndex: _pageIndex,
              onDestinationSelected: (int index) {
                setState(() {
                  _pageIndex = index;
                });
              },
              labelType: NavigationRailLabelType.all,
              destinations: const <NavigationRailDestination>[
                NavigationRailDestination(
                  icon: Icon(Icons.verified_user_outlined),
                  selectedIcon: Icon(Icons.verified_user),
                  label: Text('Verify'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.dashboard_outlined),
                  selectedIcon: Icon(Icons.dashboard),
                  label: Text('Overview'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.show_chart),
                  selectedIcon: Icon(Icons.stacked_line_chart),
                  label: Text('Flight'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.list_alt_outlined),
                  selectedIcon: Icon(Icons.list_alt),
                  label: Text('Messages'),
                ),
              ],
            ),
            VerticalDivider(
              width: 1,
              color: colorScheme.outlineVariant,
            ),
            Expanded(child: _buildPage()),
          ],
        ),
      ),
    );
  }

  Widget _buildPage() {
    return switch (_pageIndex) {
      0 => _VerifyPage(
          logName: _logName,
          logBytes: _logBytes,
          keyName: _keyName,
          publicKeyBytes: _publicKeyBytes,
          busy: _busy,
          message: _message,
          report: _report,
          onPickLog: _pickLog,
          onPickKey: _pickPublicKey,
          onVerify: _runVerification,
        ),
      1 => _OverviewPage(report: _report, analysis: _analysis),
      2 => _FlightDataPage(analysis: _analysis),
      _ => _MessagesPage(analysis: _analysis),
    };
  }
}

class _LogWorkRequest {
  const _LogWorkRequest({
    required this.data,
    required this.fileName,
    this.publicKeyBytes,
  });

  final Uint8List data;
  final Uint8List? publicKeyBytes;
  final String fileName;
}

class _LogWorkResult {
  const _LogWorkResult({
    required this.report,
    required this.analysis,
  });

  final SecureLogReport report;
  final DataFlashLog analysis;
}

Future<_LogWorkResult> _verifyAndParseLog(_LogWorkRequest request) async {
  final SecureLogReport report = await const SecureLogVerifier().verify(
    request.data,
    publicKeyBytes: request.publicKeyBytes,
    fileName: request.fileName,
  );
  final DataFlashLog analysis = const DataFlashParser().parse(
    request.data,
    fileName: request.fileName,
  );
  return _LogWorkResult(report: report, analysis: analysis);
}

class _VerifyPage extends StatelessWidget {
  const _VerifyPage({
    required this.logName,
    required this.logBytes,
    required this.keyName,
    required this.publicKeyBytes,
    required this.busy,
    required this.message,
    required this.report,
    required this.onPickLog,
    required this.onPickKey,
    required this.onVerify,
  });

  final String? logName;
  final Uint8List? logBytes;
  final String? keyName;
  final Uint8List? publicKeyBytes;
  final bool busy;
  final String? message;
  final SecureLogReport? report;
  final VoidCallback onPickLog;
  final VoidCallback onPickKey;
  final VoidCallback onVerify;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    final TextTheme textTheme = Theme.of(context).textTheme;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        Text('Secure log verifier', style: textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text(
          'Checks the 0xA5 secure-log header, chunk hash chain, SLOG end '
          'record, and Monocypher Ed25519-Blake2b device signature.',
          style: textTheme.bodyLarge?.copyWith(
            color: colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 24),
        _InputPanel(
          logName: logName,
          logBytes: logBytes,
          keyName: keyName,
          publicKeyBytes: publicKeyBytes,
          busy: busy,
          onPickLog: onPickLog,
          onPickKey: onPickKey,
          onVerify: onVerify,
        ),
        const SizedBox(height: 16),
        if (busy) const LinearProgressIndicator(),
        if (message != null) ...<Widget>[
          const SizedBox(height: 16),
          _MessageBanner(report: report, message: message!),
        ],
        if (report != null) ...<Widget>[
          const SizedBox(height: 16),
          _ReportPanel(report: report!),
        ],
      ],
    );
  }
}

class _OverviewPage extends StatelessWidget {
  const _OverviewPage({
    required this.report,
    required this.analysis,
  });

  final SecureLogReport? report;
  final DataFlashLog? analysis;

  @override
  Widget build(BuildContext context) {
    final DataFlashLog? log = analysis;
    final TextTheme textTheme = Theme.of(context).textTheme;
    if (log == null) {
      return const _EmptyAnalysisPage();
    }

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        Text('Log overview', style: textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text(
          '${log.fileName} decoded into ${log.totalMessages} DataFlash records '
          'across ${log.formats.length} message formats.',
          style: textTheme.bodyLarge?.copyWith(
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 24),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final int columns = constraints.maxWidth >= 900
                ? 4
                : constraints.maxWidth >= 620
                    ? 2
                    : 1;
            const double gap = 12;
            final double width =
                (constraints.maxWidth - (columns - 1) * gap) / columns;
            return Wrap(
              spacing: gap,
              runSpacing: gap,
              children: <Widget>[
                _StatCard(
                  width: width,
                  icon: Icons.timer,
                  label: 'Duration',
                  value: _secondsLabel(log.durationSeconds),
                ),
                _StatCard(
                  width: width,
                  icon: Icons.terrain,
                  label: 'Max Altitude',
                  value: _metersLabel(log.maxAltitude),
                ),
                _StatCard(
                  width: width,
                  icon: Icons.battery_charging_full,
                  label: 'Min Voltage',
                  value: _voltsLabel(log.minBatteryVoltage),
                ),
                _StatCard(
                  width: width,
                  icon: Icons.settings,
                  label: 'Parameters',
                  value: log.parameterCount.toString(),
                ),
              ],
            );
          },
        ),
        const SizedBox(height: 16),
        if (report != null)
          _MessageBanner(report: report, message: report!.summary),
        const SizedBox(height: 16),
        _MessageCountPanel(analysis: log),
      ],
    );
  }
}

class _FlightDataPage extends StatelessWidget {
  const _FlightDataPage({required this.analysis});

  final DataFlashLog? analysis;

  @override
  Widget build(BuildContext context) {
    final DataFlashLog? log = analysis;
    if (log == null) {
      return const _EmptyAnalysisPage();
    }

    final List<DataSeries> series = log.chartSeries;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        Text('Flight data', style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text(
          'UAV LogViewer-style quick plots from ATT, BARO, BAT, and GPS records.',
          style: Theme.of(context).textTheme.bodyLarge?.copyWith(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
        ),
        const SizedBox(height: 24),
        if (series.isEmpty)
          const _EmptyAnalysisCard(
            message: 'No plottable ATT, BARO, BAT, or GPS records were found.',
          )
        else
          for (final DataSeries chart in series) ...<Widget>[
            _ChartCard(series: chart),
            const SizedBox(height: 16),
          ],
      ],
    );
  }
}

class _MessagesPage extends StatelessWidget {
  const _MessagesPage({required this.analysis});

  final DataFlashLog? analysis;

  @override
  Widget build(BuildContext context) {
    final DataFlashLog? log = analysis;
    if (log == null) {
      return const _EmptyAnalysisPage();
    }

    final List<DataFlashMessage> messages =
        log.named('MSG').take(80).toList(growable: false);
    final List<DataFlashMessage> parameters =
        log.named('PARM').take(120).toList(growable: false);

    return ListView(
      padding: const EdgeInsets.all(24),
      children: <Widget>[
        Text('Messages', style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text(
          'Decoded text messages, parameter values, and known DataFlash formats.',
          style: Theme.of(context).textTheme.bodyLarge?.copyWith(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
        ),
        const SizedBox(height: 24),
        _LogTextPanel(title: 'Log messages', messages: messages),
        const SizedBox(height: 16),
        _ParameterPanel(parameters: parameters),
        const SizedBox(height: 16),
        _FormatPanel(formats: log.formats),
      ],
    );
  }
}

class _MessageCountPanel extends StatelessWidget {
  const _MessageCountPanel({required this.analysis});

  final DataFlashLog analysis;

  @override
  Widget build(BuildContext context) {
    final List<MapEntry<String, int>> counts =
        analysis.topMessageCounts.take(24).toList();

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              'Message distribution',
              style: Theme.of(context).textTheme.titleLarge,
            ),
            const SizedBox(height: 12),
            for (final MapEntry<String, int> entry in counts)
              _CountBar(
                name: entry.key,
                count: entry.value,
                max: counts.first.value,
              ),
          ],
        ),
      ),
    );
  }
}

class _CountBar extends StatelessWidget {
  const _CountBar({
    required this.name,
    required this.count,
    required this.max,
  });

  final String name;
  final int count;
  final int max;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        children: <Widget>[
          SizedBox(width: 56, child: Text(name)),
          Expanded(
            child: ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(
                minHeight: 10,
                value: max == 0 ? 0 : count / max,
                backgroundColor: colorScheme.surfaceContainerHighest,
              ),
            ),
          ),
          const SizedBox(width: 12),
          SizedBox(
            width: 64,
            child: Text(
              count.toString(),
              textAlign: TextAlign.end,
            ),
          ),
        ],
      ),
    );
  }
}

class _ChartCard extends StatelessWidget {
  const _ChartCard({required this.series});

  final DataSeries series;

  @override
  Widget build(BuildContext context) {
    final List<Color> colors = <Color>[
      Theme.of(context).colorScheme.primary,
      Theme.of(context).colorScheme.secondary,
      const Color(0xFF8A4B00),
      const Color(0xFF6B4FA3),
    ];

    final List<LineChartBarData> bars = <LineChartBarData>[
      for (int i = 0; i < series.lines.length; i++)
        LineChartBarData(
          spots: <FlSpot>[
            for (final DataPoint point in series.lines[i].points)
              FlSpot(point.x, point.y),
          ],
          color: colors[i % colors.length],
          barWidth: 2,
          dotData: const FlDotData(show: false),
        ),
    ];

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    series.title,
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                ),
                Wrap(
                  spacing: 12,
                  children: <Widget>[
                    for (int i = 0; i < series.lines.length; i++)
                      _LegendItem(
                        color: colors[i % colors.length],
                        label: series.lines[i].label,
                      ),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 16),
            SizedBox(
              height: 280,
              child: LineChart(
                LineChartData(
                  lineBarsData: bars,
                  gridData: const FlGridData(show: true),
                  borderData: FlBorderData(show: true),
                  titlesData: const FlTitlesData(
                    rightTitles: AxisTitles(),
                    topTitles: AxisTitles(),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _LegendItem extends StatelessWidget {
  const _LegendItem({
    required this.color,
    required this.label,
  });

  final Color color;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Container(
          width: 10,
          height: 10,
          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        ),
        const SizedBox(width: 6),
        Text(label),
      ],
    );
  }
}

class _LogTextPanel extends StatelessWidget {
  const _LogTextPanel({
    required this.title,
    required this.messages,
  });

  final String title;
  final List<DataFlashMessage> messages;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(title, style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 12),
            if (messages.isEmpty)
              const Text('No MSG records found.')
            else
              for (final DataFlashMessage message in messages)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 3),
                  child: SelectableText(message.text('Message')),
                ),
          ],
        ),
      ),
    );
  }
}

class _ParameterPanel extends StatelessWidget {
  const _ParameterPanel({required this.parameters});

  final List<DataFlashMessage> parameters;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text('Parameters', style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 12),
            if (parameters.isEmpty)
              const Text('No PARM records found.')
            else
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  columns: const <DataColumn>[
                    DataColumn(label: Text('Name')),
                    DataColumn(label: Text('Value')),
                    DataColumn(label: Text('Default')),
                  ],
                  rows: <DataRow>[
                    for (final DataFlashMessage parameter in parameters)
                      DataRow(
                        cells: <DataCell>[
                          DataCell(Text(parameter.text('Name'))),
                          DataCell(
                              Text(_numberText(parameter.number('Value')))),
                          DataCell(
                            Text(_numberText(parameter.number('Default'))),
                          ),
                        ],
                      ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class _FormatPanel extends StatelessWidget {
  const _FormatPanel({required this.formats});

  final List<DataFlashFormat> formats;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text('Formats', style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 12),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: DataTable(
                columns: const <DataColumn>[
                  DataColumn(label: Text('Name')),
                  DataColumn(label: Text('Type')),
                  DataColumn(label: Text('Length')),
                  DataColumn(label: Text('Format')),
                  DataColumn(label: Text('Columns')),
                ],
                rows: <DataRow>[
                  for (final DataFlashFormat format in formats.take(120))
                    DataRow(
                      cells: <DataCell>[
                        DataCell(Text(format.name)),
                        DataCell(Text('0x${format.type.toRadixString(16)}')),
                        DataCell(Text(format.length.toString())),
                        DataCell(Text(format.format)),
                        DataCell(Text(format.columns.join(', '))),
                      ],
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _EmptyAnalysisPage extends StatelessWidget {
  const _EmptyAnalysisPage();

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(24),
      children: const <Widget>[
        _EmptyAnalysisCard(
          message: 'Load a secure BIN log on the Verify page to view analysis.',
        ),
      ],
    );
  }
}

class _EmptyAnalysisCard extends StatelessWidget {
  const _EmptyAnalysisCard({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Row(
          children: <Widget>[
            Icon(Icons.info, color: Theme.of(context).colorScheme.primary),
            const SizedBox(width: 12),
            Expanded(child: Text(message)),
          ],
        ),
      ),
    );
  }
}

class _InputPanel extends StatelessWidget {
  const _InputPanel({
    required this.logName,
    required this.logBytes,
    required this.keyName,
    required this.publicKeyBytes,
    required this.busy,
    required this.onPickLog,
    required this.onPickKey,
    required this.onVerify,
  });

  final String? logName;
  final Uint8List? logBytes;
  final String? keyName;
  final Uint8List? publicKeyBytes;
  final bool busy;
  final VoidCallback onPickLog;
  final VoidCallback onPickKey;
  final VoidCallback onVerify;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Wrap(
              spacing: 12,
              runSpacing: 12,
              children: <Widget>[
                ElevatedButton.icon(
                  onPressed: busy ? null : onPickLog,
                  icon: const Icon(Icons.upload_file),
                  label: const Text('Select BIN'),
                ),
                ElevatedButton.icon(
                  onPressed: busy ? null : onPickKey,
                  icon: const Icon(Icons.key),
                  label: const Text('Add Public Key'),
                ),
                FilledButton.icon(
                  onPressed: busy || logBytes == null ? null : onVerify,
                  icon: const Icon(Icons.verified_user),
                  label: const Text('Verify Log'),
                ),
              ],
            ),
            const SizedBox(height: 16),
            _FileRow(
              icon: Icons.description,
              label: 'Log file',
              value: logName == null
                  ? 'No log selected'
                  : '$logName (${_formatBytes(logBytes?.length ?? 0)})',
            ),
            const SizedBox(height: 8),
            _FileRow(
              icon: Icons.vpn_key,
              label: 'Public key',
              value: keyName == null
                  ? 'No key selected'
                  : '$keyName (${publicKeyBytes?.length ?? 0} bytes)',
            ),
          ],
        ),
      ),
    );
  }
}

class _FileRow extends StatelessWidget {
  const _FileRow({
    required this.icon,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    return Row(
      children: <Widget>[
        Icon(icon, size: 20, color: colorScheme.primary),
        const SizedBox(width: 10),
        SizedBox(
          width: 92,
          child: Text(
            label,
            style: Theme.of(context).textTheme.titleSmall,
          ),
        ),
        Expanded(
          child: Text(
            value,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
    );
  }
}

class _MessageBanner extends StatelessWidget {
  const _MessageBanner({
    required this.report,
    required this.message,
  });

  final SecureLogReport? report;
  final String message;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    final SecureLogStatus? status = report?.status;
    final Color color = switch (status) {
      SecureLogStatus.fullPass => const Color(0xFF116B4F),
      SecureLogStatus.chainPass => const Color(0xFF6E5A00),
      SecureLogStatus.incomplete => const Color(0xFF8A4B00),
      SecureLogStatus.fail => colorScheme.error,
      null => colorScheme.primary,
    };

    return Container(
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      padding: const EdgeInsets.all(14),
      child: Row(
        children: <Widget>[
          Icon(_statusIcon(status), color: color),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              message,
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    color: color,
                  ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ReportPanel extends StatelessWidget {
  const _ReportPanel({required this.report});

  final SecureLogReport report;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          'Verification report',
          style: Theme.of(context).textTheme.titleLarge,
        ),
        const SizedBox(height: 12),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final int columns = constraints.maxWidth >= 900
                ? 4
                : constraints.maxWidth >= 620
                    ? 2
                    : 1;
            const double gap = 12;
            final double width =
                (constraints.maxWidth - (columns - 1) * gap) / columns;
            return Wrap(
              spacing: gap,
              runSpacing: gap,
              children: <Widget>[
                _StatCard(
                  width: width,
                  icon: Icons.memory,
                  label: 'Device ID',
                  value: report.deviceIdLabel,
                ),
                _StatCard(
                  width: width,
                  icon: Icons.system_update,
                  label: 'Firmware',
                  value: report.firmwareLabel,
                ),
                _StatCard(
                  width: width,
                  icon: Icons.tag,
                  label: 'Log Number',
                  value: report.logCounter?.toString() ?? '--',
                ),
                _StatCard(
                  width: width,
                  icon: Icons.view_list,
                  label: 'Chunks',
                  value: report.chunks.toString(),
                ),
              ],
            );
          },
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              children: <Widget>[
                _CheckRow(
                  label: 'Header H0',
                  value: report.headerOk ? 'Match' : 'Mismatch',
                  ok: report.headerOk,
                ),
                _CheckRow(
                  label: 'Hash chain',
                  value: report.errors.isEmpty
                      ? 'All ${report.chunks} chunks correct'
                      : report.errors.first,
                  ok: report.errors.isEmpty,
                ),
                _CheckRow(
                  label: 'SLOG end record',
                  value: report.hasEndRecord
                      ? 'Found at ${report.endRecord!.offset}'
                      : 'Not found',
                  ok: report.hasEndRecord,
                ),
                _CheckRow(
                  label: 'Final hash',
                  value: report.finalHashMatches ? 'Match' : 'Mismatch',
                  ok: report.finalHashMatches,
                ),
                _CheckRow(
                  label: 'Signature',
                  value: report.signatureMessage ?? 'Not checked',
                  ok: report.signatureOk,
                  warning: report.hasEndRecord &&
                      report.endRecord!.signatureLength == 64 &&
                      !report.signatureChecked,
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _DetailLine('File', report.fileName),
                _DetailLine('Size', _formatBytes(report.fileSize)),
                _DetailLine('Algorithm', report.algorithmLabel),
                _DetailLine(
                    'Header stored', _shortHex(report.storedHeaderHash)),
                _DetailLine(
                  'Header computed',
                  _shortHex(report.computedHeaderHash),
                ),
                _DetailLine('Chain tail', _shortHex(report.chainTail)),
                _DetailLine(
                  'Final hash',
                  _shortHex(report.endRecord?.finalHash),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _StatCard extends StatelessWidget {
  const _StatCard({
    required this.width,
    required this.icon,
    required this.label,
    required this.value,
  });

  final double width;
  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    return SizedBox(
      width: width,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            children: <Widget>[
              Icon(icon, color: colorScheme.secondary),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      label,
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                            color: colorScheme.onSurfaceVariant,
                          ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      value,
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _CheckRow extends StatelessWidget {
  const _CheckRow({
    required this.label,
    required this.value,
    required this.ok,
    this.warning = false,
  });

  final String label;
  final String value;
  final bool ok;
  final bool warning;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    final Color color = ok
        ? const Color(0xFF116B4F)
        : warning
            ? const Color(0xFF8A6A00)
            : colorScheme.error;

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            ok
                ? Icons.check_circle
                : warning
                    ? Icons.info
                    : Icons.error,
            color: color,
            size: 20,
          ),
          const SizedBox(width: 10),
          SizedBox(
            width: 130,
            child: Text(
              label,
              style: Theme.of(context).textTheme.titleSmall,
            ),
          ),
          Expanded(child: Text(value)),
        ],
      ),
    );
  }
}

class _DetailLine extends StatelessWidget {
  const _DetailLine(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final ColorScheme colorScheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 130,
            child: Text(
              label,
              style: Theme.of(context).textTheme.titleSmall,
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: TextStyle(color: colorScheme.onSurfaceVariant),
            ),
          ),
        ],
      ),
    );
  }
}

IconData _statusIcon(SecureLogStatus? status) {
  return switch (status) {
    SecureLogStatus.fullPass => Icons.verified,
    SecureLogStatus.chainPass => Icons.security,
    SecureLogStatus.incomplete => Icons.info,
    SecureLogStatus.fail => Icons.error,
    null => Icons.info,
  };
}

String _formatBytes(int bytes) {
  if (bytes >= 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  if (bytes >= 1024) {
    return '${(bytes / 1024).toStringAsFixed(1)} KB';
  }
  return '$bytes B';
}

String _secondsLabel(double? seconds) {
  if (seconds == null) {
    return '--';
  }
  if (seconds >= 60) {
    final int minutes = seconds ~/ 60;
    final int rest = (seconds % 60).round();
    return '${minutes}m ${rest}s';
  }
  return '${seconds.toStringAsFixed(1)} s';
}

String _metersLabel(double? meters) {
  if (meters == null) {
    return '--';
  }
  return '${meters.toStringAsFixed(1)} m';
}

String _voltsLabel(double? volts) {
  if (volts == null) {
    return '--';
  }
  return '${volts.toStringAsFixed(2)} V';
}

String _numberText(double? value) {
  if (value == null) {
    return '--';
  }
  final double rounded = double.parse(value.toStringAsFixed(4));
  return rounded.toString();
}

String _shortHex(Uint8List? bytes) {
  if (bytes == null || bytes.isEmpty) {
    return '--';
  }
  final String hex =
      bytes.map((int byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  if (hex.length <= 32) {
    return hex;
  }
  return '${hex.substring(0, 16)}...${hex.substring(hex.length - 16)}';
}
