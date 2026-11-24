import 'package:flutter_test/flutter_test.dart';

import 'package:netwarden_mobile/main.dart';

void main() {
  test('number formatting', () {
    expect(fmtInt(0), '0');
    expect(fmtInt(1234), '1,234');
    expect(fmtInt(232587), '232,587');
  });

  test('relative time', () {
    expect(ago(0), 'never');
    expect(ago(DateTime.now().millisecondsSinceEpoch), 'just now');
  });
}
