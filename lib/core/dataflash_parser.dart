import 'dart:math' as math;
import 'dart:typed_data';

const int dataFlashHeader1 = 0xA3;
const int dataFlashHeader2 = 0x95;
const int dataFlashFmtType = 0x80;

class DataFlashParser {
  const DataFlashParser();

  DataFlashLog parse(Uint8List data, {String fileName = 'log'}) {
    final Map<int, DataFlashFormat> formats = <int, DataFlashFormat>{};
    final Map<String, int> counts = <String, int>{};
    final List<DataFlashMessage> important = <DataFlashMessage>[];
    final ByteData bytes = ByteData.sublistView(data);
    int position = data.length > 64 && data[0] == 0xA5 ? 64 : 0;

    while (position <= data.length - 3) {
      if (data[position] != dataFlashHeader1 ||
          data[position + 1] != dataFlashHeader2) {
        position += 1;
        continue;
      }

      final int type = data[position + 2];
      if (type == dataFlashFmtType && position + 89 <= data.length) {
        final DataFlashFormat format = _parseFormat(data, position);
        formats[format.type] = format;
        counts.update('FMT', (int value) => value + 1, ifAbsent: () => 1);
        position += 89;
        continue;
      }

      final DataFlashFormat? format = formats[type];
      if (format == null || position + format.length > data.length) {
        position += 1;
        continue;
      }

      counts.update(format.name, (int value) => value + 1, ifAbsent: () => 1);
      if (_isImportant(format.name)) {
        final Map<String, Object?> values = _parseValues(
          bytes,
          data,
          position + 3,
          format,
        );
        important.add(DataFlashMessage(format: format, values: values));
      }
      position += format.length;
    }

    return DataFlashLog(
      fileName: fileName,
      fileSize: data.length,
      formats: formats.values.toList()
        ..sort(
            (DataFlashFormat a, DataFlashFormat b) => a.name.compareTo(b.name)),
      messageCounts: counts,
      messages: important,
    );
  }

  DataFlashFormat _parseFormat(Uint8List data, int position) {
    final int payload = position + 3;
    final int type = data[payload];
    final int length = data[payload + 1];
    final String name = _readText(data, payload + 2, 4);
    final String format = _readText(data, payload + 6, 16);
    final String columns = _readText(data, payload + 22, 64);
    return DataFlashFormat(
      type: type,
      length: length,
      name: name,
      format: format,
      columns: columns.split(',').where((String e) => e.isNotEmpty).toList(),
    );
  }

  Map<String, Object?> _parseValues(
    ByteData bytes,
    Uint8List data,
    int offset,
    DataFlashFormat format,
  ) {
    final Map<String, Object?> values = <String, Object?>{};
    int cursor = offset;
    for (int i = 0;
        i < format.format.length && i < format.columns.length;
        i++) {
      final String column = format.columns[i];
      final String code = format.format[i];
      final _DecodedValue decoded = _decodeValue(bytes, data, cursor, code);
      values[column] = decoded.value;
      cursor += decoded.size;
    }
    return values;
  }

  _DecodedValue _decodeValue(
    ByteData bytes,
    Uint8List data,
    int offset,
    String code,
  ) {
    return switch (code) {
      'b' => _DecodedValue(bytes.getInt8(offset), 1),
      'B' => _DecodedValue(bytes.getUint8(offset), 1),
      'h' => _DecodedValue(bytes.getInt16(offset, Endian.little), 2),
      'H' => _DecodedValue(bytes.getUint16(offset, Endian.little), 2),
      'i' => _DecodedValue(bytes.getInt32(offset, Endian.little), 4),
      'I' => _DecodedValue(bytes.getUint32(offset, Endian.little), 4),
      'q' => _DecodedValue(bytes.getInt64(offset, Endian.little), 8),
      'Q' => _DecodedValue(bytes.getUint64(offset, Endian.little), 8),
      'f' => _DecodedValue(bytes.getFloat32(offset, Endian.little), 4),
      'd' => _DecodedValue(bytes.getFloat64(offset, Endian.little), 8),
      'c' => _DecodedValue(bytes.getInt16(offset, Endian.little) / 100.0, 2),
      'C' => _DecodedValue(bytes.getUint16(offset, Endian.little) / 100.0, 2),
      'e' => _DecodedValue(bytes.getInt32(offset, Endian.little) / 100.0, 4),
      'E' => _DecodedValue(bytes.getUint32(offset, Endian.little) / 100.0, 4),
      'L' => _DecodedValue(bytes.getInt32(offset, Endian.little) / 1.0e7, 4),
      'n' => _DecodedValue(_readText(data, offset, 4), 4),
      'N' => _DecodedValue(_readText(data, offset, 16), 16),
      'Z' => _DecodedValue(_readText(data, offset, 64), 64),
      'M' => _DecodedValue(bytes.getUint8(offset), 1),
      _ => _DecodedValue(bytes.getUint8(offset), 1),
    };
  }

  bool _isImportant(String name) {
    return const <String>{
      'AHR2',
      'ATT',
      'BARO',
      'BAT',
      'GPS',
      'IMU',
      'MODE',
      'MSG',
      'PARM',
      'RCIN',
      'RCOU',
    }.contains(name);
  }
}

class DataFlashLog {
  const DataFlashLog({
    required this.fileName,
    required this.fileSize,
    required this.formats,
    required this.messageCounts,
    required this.messages,
  });

  final String fileName;
  final int fileSize;
  final List<DataFlashFormat> formats;
  final Map<String, int> messageCounts;
  final List<DataFlashMessage> messages;

  int get totalMessages => messageCounts.values
      .fold<int>(0, (int total, int count) => total + count);

  List<MapEntry<String, int>> get topMessageCounts {
    return messageCounts.entries.toList()
      ..sort((MapEntry<String, int> a, MapEntry<String, int> b) =>
          b.value.compareTo(a.value));
  }

  Iterable<DataFlashMessage> named(String name) =>
      messages.where((DataFlashMessage message) => message.format.name == name);

  double? get durationSeconds {
    final List<double> times = messages
        .map((DataFlashMessage message) => message.number('TimeUS'))
        .whereType<double>()
        .toList();
    if (times.length < 2) {
      return null;
    }
    times.sort();
    return (times.last - times.first) / 1000000.0;
  }

  double? get maxAltitude {
    final Iterable<double> values = <double?>[
      ...named('GPS').map((DataFlashMessage message) => message.number('Alt')),
      ...named('BARO').map((DataFlashMessage message) => message.number('Alt')),
    ].whereType<double>();
    if (values.isEmpty) {
      return null;
    }
    return values.reduce(math.max);
  }

  double? get minBatteryVoltage {
    final Iterable<double> values = named('BAT')
        .map((DataFlashMessage message) => message.number('Volt'))
        .whereType<double>();
    if (values.isEmpty) {
      return null;
    }
    return values.reduce(math.min);
  }

  int get parameterCount => named('PARM').length;

  List<DataSeries> get chartSeries {
    return <DataSeries>[
      DataSeries.fromMessages(
        title: 'Attitude',
        messages: named('ATT'),
        fields: const <String>['Roll', 'Pitch', 'Yaw'],
      ),
      DataSeries.fromMessages(
        title: 'Altitude',
        messages: named('BARO'),
        fields: const <String>['Alt'],
      ),
      DataSeries.fromMessages(
        title: 'Battery',
        messages: named('BAT'),
        fields: const <String>['Volt', 'Curr'],
      ),
      DataSeries.fromMessages(
        title: 'GPS Speed',
        messages: named('GPS'),
        fields: const <String>['Spd', 'VZ'],
      ),
    ].where((DataSeries series) => series.lines.isNotEmpty).toList();
  }
}

class DataFlashFormat {
  const DataFlashFormat({
    required this.type,
    required this.length,
    required this.name,
    required this.format,
    required this.columns,
  });

  final int type;
  final int length;
  final String name;
  final String format;
  final List<String> columns;
}

class DataFlashMessage {
  const DataFlashMessage({
    required this.format,
    required this.values,
  });

  final DataFlashFormat format;
  final Map<String, Object?> values;

  double? number(String field) {
    final Object? value = values[field];
    if (value is num) {
      return value.toDouble();
    }
    return null;
  }

  String text(String field) => values[field]?.toString() ?? '';
}

class DataSeries {
  const DataSeries({
    required this.title,
    required this.lines,
  });

  factory DataSeries.fromMessages({
    required String title,
    required Iterable<DataFlashMessage> messages,
    required List<String> fields,
  }) {
    final List<DataFlashMessage> rows = messages.toList();
    if (rows.isEmpty) {
      return DataSeries(title: title, lines: const <DataLine>[]);
    }

    final double? startTime = rows.first.number('TimeUS');
    if (startTime == null) {
      return DataSeries(title: title, lines: const <DataLine>[]);
    }

    final List<DataLine> lines = <DataLine>[];
    for (final String field in fields) {
      final List<DataPoint> points = <DataPoint>[];
      for (final DataFlashMessage row in rows) {
        final double? time = row.number('TimeUS');
        final double? value = row.number(field);
        if (time != null && value != null && value.isFinite) {
          points.add(DataPoint((time - startTime) / 1000000.0, value));
        }
      }
      if (points.isNotEmpty) {
        lines.add(DataLine(label: field, points: _decimate(points)));
      }
    }
    return DataSeries(title: title, lines: lines);
  }

  final String title;
  final List<DataLine> lines;
}

class DataLine {
  const DataLine({
    required this.label,
    required this.points,
  });

  final String label;
  final List<DataPoint> points;
}

class DataPoint {
  const DataPoint(this.x, this.y);

  final double x;
  final double y;
}

class _DecodedValue {
  const _DecodedValue(this.value, this.size);

  final Object? value;
  final int size;
}

List<DataPoint> _decimate(List<DataPoint> points) {
  const int maxPoints = 700;
  if (points.length <= maxPoints) {
    return points;
  }
  final int step = (points.length / maxPoints).ceil();
  return <DataPoint>[
    for (int i = 0; i < points.length; i += step) points[i],
  ];
}

String _readText(Uint8List data, int offset, int maxLength) {
  final int end = math.min(offset + maxLength, data.length);
  int actualEnd = offset;
  while (actualEnd < end && data[actualEnd] != 0) {
    actualEnd += 1;
  }
  return String.fromCharCodes(data.sublist(offset, actualEnd)).trim();
}
