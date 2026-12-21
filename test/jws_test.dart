import 'dart:convert';

import 'package:jose/src/jwk.dart';
import 'package:jose/src/jws.dart';
import 'package:jose/src/jose.dart';
import 'package:test/test.dart';

void main() {
  group('JWS Examples from RFC7515', () {
    group('Example JWS Using HMAC SHA-256', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          JsonWebKey.fromJson({
            'kty': 'oct',
            'k':
                'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow'
          }),
          'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
    });
    group('Example JWS Using RSASSA-PKCS1-v1_5 SHA-256', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          JsonWebKey.fromJson({
            'kty': 'RSA',
            'n': 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx'
                'HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs'
                'D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH'
                'SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV'
                'MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8'
                'NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
            'e': 'AQAB',
            'd': 'Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97I'
                'jlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0'
                'BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn'
                '439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYT'
                'CBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLh'
                'BOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ',
            'p': '4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdi'
                'YrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPG'
                'BY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc',
            'q': 'uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxa'
                'ewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA'
                '-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc',
            'dp': 'BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3Q'
                'CLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb'
                '34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0',
            'dq': 'h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa'
                '7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-ky'
                'NlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU',
            'qi': 'IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2o'
                'y26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLU'
                'W0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U'
          }),
          'eyJhbGciOiJSUzI1NiJ9.'
          'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt'
          'cGxlLmNvbS9pc19yb290Ijp0cnVlfQ.'
          'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7'
          'AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4'
          'BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K'
          '0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv'
          'hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB'
          'p0igcN_IoypGlUPQGe77Rw');
    });
    group('Example JWS Using ECDSA P-256 SHA-256', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          JsonWebKey.fromJson({
            'kty': 'EC',
            'crv': 'P-256',
            'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI'
          }),
          'eyJhbGciOiJFUzI1NiJ9.'
          'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt'
          'cGxlLmNvbS9pc19yb290Ijp0cnVlfQ.'
          'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSA'
          'pmWQxfKTUJqPP3-Kg6NU1Q');
    });
    group('Example JWS Using ECDSA P-521 SHA-512', () {
      _doTests(
          'Payload',
          JsonWebKey.fromJson({
            'kty': 'EC',
            'crv': 'P-521',
            'x': 'AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_'
                'NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk',
            'y': 'ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDl'
                'y79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2',
            'd': 'AY5pb7A0UFiB3RELSD64fTLOSV_jazdF7fLYyuTw8lOfRhWg6Y6rUrPA'
                'xerEzgdRhajnu0ferB0d53vM9mE15j2C'
          }),
          'eyJhbGciOiJFUzUxMiJ9.'
              'UGF5bG9hZA.'
              'AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq'
              'wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp'
              'EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn');
    });
    group('Example Unsecured JWS', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          null,
          'eyJhbGciOiJub25lIn0.'
          'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt'
          'cGxlLmNvbS9pc19yb290Ijp0cnVlfQ.',
          allowedAlgorithms: ['none']);
    });
    group('Example JWS Using General JWS JSON Serialization', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          JsonWebKeySet.fromKeys([
            JsonWebKey.fromJson({
              'kty': 'RSA',
              'kid': '2010-12-29',
              'n': 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx'
                  'HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs'
                  'D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH'
                  'SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV'
                  'MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8'
                  'NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
              'e': 'AQAB',
              'd': 'Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97I'
                  'jlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0'
                  'BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn'
                  '439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYT'
                  'CBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLh'
                  'BOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ',
              'p': '4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdi'
                  'YrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPG'
                  'BY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc',
              'q': 'uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxa'
                  'ewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA'
                  '-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc',
              'dp': 'BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3Q'
                  'CLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb'
                  '34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0',
              'dq': 'h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa'
                  '7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-ky'
                  'NlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU',
              'qi': 'IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2o'
                  'y26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLU'
                  'W0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U'
            }),
            JsonWebKey.fromJson({
              'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d',
              'kty': 'EC',
              'crv': 'P-256',
              'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
              'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
              'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI'
            }),
          ]),
          {
            'payload':
                'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGF'
                    'tcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
            'signatures': [
              {
                'protected': 'eyJhbGciOiJSUzI1NiJ9',
                'header': {'kid': '2010-12-29'},
                'signature': 'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZ'
                    'mh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjb'
                    'KBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHl'
                    'b1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZES'
                    'c6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AX'
                    'LIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw'
              },
              {
                'protected': 'eyJhbGciOiJFUzI1NiJ9',
                'header': {'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d'},
                'signature':
                    'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8IS'
                        'lSApmWQxfKTUJqPP3-Kg6NU1Q'
              }
            ]
          });
    });
    group('Example JWS Using Flattened JWS JSON Serialization', () {
      _doTests(
          {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': true},
          JsonWebKey.fromJson({
            'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d',
            'kty': 'EC',
            'crv': 'P-256',
            'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            'd': 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI'
          }),
          {
            'payload':
                'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGF'
                    'tcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
            'protected': 'eyJhbGciOiJFUzI1NiJ9',
            'header': {'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d'},
            'signature':
                'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8IS'
                    'lSApmWQxfKTUJqPP3-Kg6NU1Q'
          });
    });
  });
  group('Special algorithms JWS', () {
    test('Signing with `none`', () async {
      var payload = 'I am disguised';
      var builder = JsonWebSignatureBuilder()..content = payload;

      builder.addRecipient(null, algorithm: 'none');
      var jws = builder.build();

      var keyStore = JsonWebKeyStore();
      jws = JsonWebSignature.fromCompactSerialization(
          jws.toCompactSerialization());

      expect(jws.getPayload(keyStore), throwsException);

      expect(
          (await jws.getPayload(keyStore, allowedAlgorithms: ['none']))
              .stringContent,
          payload);
    });

    test('Does not fall back to `none` when the key cannot sign', () {
      var rsa = JsonWebKey.generate('RS256');
      var keys = {
        'short secret': JsonWebKey.symmetric(key: BigInt.one << 152),
        'public key':
            JsonWebKey.fromCryptoKeys(publicKey: rsa.cryptoKeyPair.publicKey),
      };

      keys.forEach((name, key) {
        var builder = JsonWebSignatureBuilder()
          ..content = 'I am signed'
          ..addRecipient(key);

        expect(builder.build, throwsA(isA<JoseException>()), reason: name);
      });
    });

    test('Rejects unsupported critical header parameters', () async {
      var builder = JsonWebSignatureBuilder()
        ..content = 'I am disguised'
        ..setProtectedHeader('crit', ['urn:example:ext'])
        ..setProtectedHeader('urn:example:ext', true);

      var key = JsonWebKey.generate('HS256');
      var keyStore = JsonWebKeyStore()..addKey(key);

      builder.addRecipient(key, algorithm: 'HS256');
      var jws = JsonWebSignature.fromCompactSerialization(
          builder.build().toCompactSerialization());

      expect(jws.getPayload(keyStore), throwsA(isA<JoseException>()));
    });
  });

  group('Critical header parameters understood by the caller', () {
    var key = JsonWebKey.generate('HS256');
    var keyStore = JsonWebKeyStore()..addKey(key);

    String sign(Map<String, dynamic> protectedHeader) {
      var builder = JsonWebSignatureBuilder()..content = 'I am disguised';
      protectedHeader.forEach(builder.setProtectedHeader);
      builder.addRecipient(key, algorithm: 'HS256');
      return builder.build().toCompactSerialization();
    }

    Future<JosePayload> getPayload(Map<String, dynamic> protectedHeader,
        List<String> understoodCriticalParameters) {
      return JsonWebSignature.fromCompactSerialization(sign(protectedHeader))
          .getPayload(keyStore,
              understoodCriticalParameters: understoodCriticalParameters);
    }

    test('Accepted when all of them are understood', () async {
      var payload = await getPayload({
        'crit': ['urn:example:a', 'urn:example:b'],
        'urn:example:a': 1,
        'urn:example:b': 2,
      }, [
        'urn:example:a',
        'urn:example:b',
        'urn:example:c'
      ]);

      expect(payload.stringContent, 'I am disguised');
      expect(payload.protectedHeader!['urn:example:a'], 1);
      expect(payload.protectedHeader!['urn:example:b'], 2);
    });

    test('Accepted by `verify`', () async {
      var jws = JsonWebSignature.fromCompactSerialization(sign({
        'crit': ['urn:example:a'],
        'urn:example:a': 1,
      }));

      expect(await jws.verify(keyStore), isFalse);
      expect(
          await jws.verify(keyStore,
              understoodCriticalParameters: ['urn:example:a']),
          isTrue);
    });

    test('Rejected when one of them is not understood', () {
      expect(
          getPayload({
            'crit': ['urn:example:a', 'urn:example:b'],
            'urn:example:a': 1,
            'urn:example:b': 2,
          }, [
            'urn:example:a'
          ]),
          throwsA(isA<JoseException>()));
    });

    test('Rejected when one of them is not in the protected header', () {
      expect(
          getPayload({
            'crit': ['urn:example:a']
          }, [
            'urn:example:a'
          ]),
          throwsA(isA<JoseException>()));
    });

    test('Rejected when `crit` is not a list of names', () {
      for (var critical in [
        [],
        'urn:example:a',
        [1],
        [
          'urn:example:a',
          {'urn:example:a': 1}
        ]
      ]) {
        expect(
            getPayload(
                {'crit': critical, 'urn:example:a': 1}, ['urn:example:a', '1']),
            throwsA(isA<JoseException>()),
            reason: '$critical');
      }
    });

    test('Rejected when `crit` is not integrity protected', () async {
      var parts = sign({}).split('.');
      JsonWebSignature jws(Map<String, dynamic> unprotectedHeader) =>
          JsonWebSignature.fromJson({
            'protected': parts[0],
            'header': unprotectedHeader,
            'payload': parts[1],
            'signature': parts[2],
          });

      expect(
          (await jws({'urn:example:a': 1}).getPayload(keyStore)).stringContent,
          'I am disguised');
      expect(
          jws({
            'crit': ['urn:example:a'],
            'urn:example:a': 1
          }).getPayload(keyStore,
              understoodCriticalParameters: ['urn:example:a']),
          throwsA(isA<JoseException>()));
    });

    test('Rejected when `b64` is critical', () {
      for (var b64 in [true, false]) {
        expect(
            getPayload({
              'crit': ['b64'],
              'b64': b64
            }, [
              'b64'
            ]),
            throwsA(isA<JoseException>()),
            reason: 'b64: $b64');
      }
    });
  });

  test('Should parse from JSON with multiple signatures (see #57)', () async {
    final testData = {
      'payload':
          'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGF'
              'tcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
      'signatures': [
        {
          'protected': 'eyJhbGciOiJSUzI1NiJ9',
          'header': {'kid': '2010-12-29'},
          'signature':
              'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZ'
                  'mh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjb'
                  'KBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHl'
                  'b1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZES'
                  'c6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AX'
                  'LIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw'
        },
        {
          'protected': 'eyJhbGciOiJFUzI1NiJ9',
          'header': {'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d'},
          'signature':
              'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8IS'
                  'lSApmWQxfKTUJqPP3-Kg6NU1Q'
        }
      ]
    };
    final jsonJWS = jsonEncode(testData);
    final jwsMap = jsonDecode(jsonJWS) as Map<String, dynamic>;
    final jws = JsonWebSignature.fromJson(jwsMap);
    expect(jws.toJson(), testData);
  });
}

void _doTests(dynamic payload, dynamic key, dynamic encoded,
    {List<String>? allowedAlgorithms}) {
  var jws = encoded is String
      ? JsonWebSignature.fromCompactSerialization(encoded)
      : JsonWebSignature.fromJson(encoded);
  var keys = key is JsonWebKeySet
      ? key
      : JsonWebKeySet.fromKeys(key == null ? [] : [key]);
  var context = JsonWebKeyStore()..addKeySet(keys);

  Future<void> expectPayload(
    JoseObject jose, {
    List<String>? allowedAlgorithms,
  }) async {
    var content =
        await jose.getPayload(context, allowedAlgorithms: allowedAlgorithms);
    if (payload is String) {
      expect(content.stringContent, payload);
    } else if (payload is Map) {
      expect(content.jsonContent, payload);
    } else if (payload is List<int>) {
      expect(content.data, payload);
    }
  }

  test('decode', () {
    expectPayload(jws, allowedAlgorithms: allowedAlgorithms);
    if (encoded is String) {
      expect(jws.toCompactSerialization(), encoded);
    } else {
      expect(jws.toJson(), encoded);
    }
  });
  test('verify', () async {
    await expectPayload(jws, allowedAlgorithms: allowedAlgorithms);
  });
  test('create', () async {
    var builder = JsonWebSignatureBuilder()..content = payload;

    if (keys.keys.isEmpty) {
      builder.addRecipient(null, algorithm: 'none');
    } else {
      for (var key in keys.keys) {
        builder.addRecipient(key);
      }
    }

    var jws = builder.build();

    if (encoded is String) jws.toCompactSerialization();
    await expectPayload(jws, allowedAlgorithms: allowedAlgorithms);
  });
}
