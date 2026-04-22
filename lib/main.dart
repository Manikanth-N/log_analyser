import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app/router.dart';
import 'app/theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    const ProviderScope(
      child: FirmGuardApp(),
    ),
  );
}

class FirmGuardApp extends StatelessWidget {
  const FirmGuardApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp.router(
      title: 'FirmGuard Log Analyser',
      debugShowCheckedModeBanner: false,
      theme: buildFirmGuardTheme(),
      routerConfig: appRouter,
    );
  }
}
