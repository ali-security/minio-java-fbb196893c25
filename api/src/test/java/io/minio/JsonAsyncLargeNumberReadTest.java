/*
 * MinIO Java SDK for Amazon S3 Compatible Cloud Storage,
 * (C) 2026 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.minio;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.async.ByteArrayFeeder;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import java.nio.charset.StandardCharsets;
import org.junit.Assert;
import org.junit.Test;

/**
 * Number length constraint bypass in non-blocking (async) JSON parsers of the bundled jackson-core
 * (CVE-2026-18401, GHSA-72hv-8253-57qq).
 */
public class JsonAsyncLargeNumberReadTest {
  private static final int TEST_NUMBER_LENGTH = StreamReadConstraints.DEFAULT_MAX_NUM_LEN * 2;

  private final JsonFactory jsonFactory = new JsonFactory();

  @Test
  public void asyncParserFailsTooLongInt() throws Exception {
    byte[] payload = buildPayloadWithLongInteger(TEST_NUMBER_LENGTH);

    try (JsonParser p = jsonFactory.createNonBlockingByteArrayParser()) {
      ByteArrayFeeder byteArrayFeeder = (ByteArrayFeeder) p;
      byteArrayFeeder.feedInput(payload, 0, payload.length);
      byteArrayFeeder.endOfInput();

      asyncParserFailsTooLongNumber(p, JsonToken.VALUE_NUMBER_INT);
    }
  }

  @Test
  public void asyncParserFailsTooLongDecimal() throws Exception {
    byte[] payload = buildPayloadWithLongDecimal(TEST_NUMBER_LENGTH);

    try (JsonParser p = jsonFactory.createNonBlockingByteArrayParser()) {
      ByteArrayFeeder byteArrayFeeder = (ByteArrayFeeder) p;
      byteArrayFeeder.feedInput(payload, 0, payload.length);
      byteArrayFeeder.endOfInput();

      asyncParserFailsTooLongNumber(p, JsonToken.VALUE_NUMBER_FLOAT);
    }
  }

  @Test
  public void asyncParserFailsTooLongDecimalWithExponent() throws Exception {
    byte[] payload = buildPayloadWithLongExponent(TEST_NUMBER_LENGTH);

    try (JsonParser p = jsonFactory.createNonBlockingByteArrayParser()) {
      ByteArrayFeeder byteArrayFeeder = (ByteArrayFeeder) p;
      byteArrayFeeder.feedInput(payload, 0, payload.length);
      byteArrayFeeder.endOfInput();

      asyncParserFailsTooLongNumber(p, JsonToken.VALUE_NUMBER_FLOAT);
    }
  }

  private void asyncParserFailsTooLongNumber(JsonParser p, JsonToken tokenMatch) throws Exception {
    boolean foundNumber = false;
    try {
      while (p.nextToken() != null) {
        if (p.currentToken() == tokenMatch) {
          foundNumber = true;
          String numberText = p.getText();
          Assert.assertEquals(
              "Async parser silently accepted all " + TEST_NUMBER_LENGTH + " digits",
              TEST_NUMBER_LENGTH,
              numberText.length());
        }
      }
      Assert.fail(
          "Async parser must reject a "
              + TEST_NUMBER_LENGTH
              + "-digit number (number found? "
              + foundNumber
              + ")");
    } catch (StreamConstraintsException e) {
      String message = e.getMessage();
      Assert.assertTrue(message, message.contains("Number value length ("));
      Assert.assertTrue(message, message.contains(" exceeds the maximum allowed"));
    }
  }

  private byte[] buildPayloadWithLongInteger(int numDigits) {
    StringBuilder sb = new StringBuilder(numDigits + 10);
    sb.append("{\"v\":");
    for (int i = 0; i < numDigits; i++) {
      sb.append((char) ('1' + (i % 9)));
    }
    sb.append('}');
    return sb.toString().getBytes(StandardCharsets.UTF_8);
  }

  private byte[] buildPayloadWithLongDecimal(int numDigits) {
    StringBuilder sb = new StringBuilder(numDigits + 10);
    sb.append("{\"v\":0.");
    for (int i = 0; i < numDigits; i++) {
      sb.append((char) ('1' + (i % 9)));
    }
    sb.append('}');
    return sb.toString().getBytes(StandardCharsets.UTF_8);
  }

  private byte[] buildPayloadWithLongExponent(int numDigits) {
    StringBuilder sb = new StringBuilder(numDigits + 10);
    sb.append("{\"v\":1.1E");
    for (int i = 0; i < numDigits; i++) {
      sb.append((char) ('1' + (i % 9)));
    }
    return sb.toString().getBytes(StandardCharsets.UTF_8);
  }
}
