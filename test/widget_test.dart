import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:log_analyser/main.dart';

void main() {
  testWidgets('renders the FirmGuard home screen', (WidgetTester tester) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: FirmGuardApp(),
      ),
    );
    await tester.pump();

    expect(find.text('FirmGuard Log Analyser'), findsOneWidget);
    expect(find.text('Secure log verifier'), findsOneWidget);
    expect(find.text('Select BIN'), findsOneWidget);
    expect(find.text('Add Public Key'), findsOneWidget);
  });
}
