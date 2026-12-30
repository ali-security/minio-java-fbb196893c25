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

package io.minio.admin;

import java.lang.reflect.Method;
import org.junit.Assert;
import org.junit.Test;

/**
 * Covert timing channel in FrodoKEM noise sampling of the bundled Bouncy Castle provider
 * (CVE-2026-5598, GHSA-p93r-85wp-75v3).
 */
public class FrodoNoiseSamplingTest {
  private static final String FRODO_PACKAGE = "org.bouncycastle.pqc.crypto.frodo.";

  // FrodoKEM-640 noise distribution table.
  private static final short[] CDF_TABLE_640 = {
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767
  };

  private static Class<?> loadFrodoClass(String name) {
    try {
      return Class.forName(
          FRODO_PACKAGE + name, false, FrodoNoiseSamplingTest.class.getClassLoader());
    } catch (ClassNotFoundException e) {
      Assert.fail(
          "Bouncy Castle without the constant-time FrodoKEM noise sampler: "
              + FRODO_PACKAGE
              + name
              + " not found");
      return null;
    }
  }

  /** Reference FrodoKEM sampling, as computed by the variable-time sampler. */
  private static short referenceSample(short[] cdf, short r) {
    int t = (r & 0xffff) >>> 1;
    int e = 0;
    for (int z = 0; z < cdf.length; z++) {
      if (t > cdf[z]) {
        e++;
      }
    }
    if (((r & 0xffff) % 2) == 1) {
      e = -e;
    }
    return (short) e;
  }

  @Test
  public void frodoEngineHasNoSecretDependentBranchingSampler() {
    Class<?> engine = loadFrodoClass("FrodoEngine");
    for (Method method : engine.getDeclaredMethods()) {
      Class<?>[] params = method.getParameterTypes();
      if ("sample".equals(method.getName()) && params.length == 1 && params[0] == short.class) {
        Assert.fail("FrodoEngine still samples noise with the variable-time sample(short) method");
      }
    }
  }

  @Test
  public void frodoNoiseSamplerMatchesReferenceDistribution() throws Exception {
    Class<?> noise = loadFrodoClass("Noise");
    Method sample =
        noise.getDeclaredMethod("sample", short[].class, short[].class, int.class, short[].class);
    sample.setAccessible(true);

    int offset = 3;
    short[] r = new short[offset + 65536];
    for (int i = 0; i < 65536; i++) {
      r[offset + i] = (short) i;
    }
    short[] s = new short[65536];
    sample.invoke(null, CDF_TABLE_640, r, offset, s);

    for (int i = 0; i < 65536; i++) {
      Assert.assertEquals(
          "noise sample for r=" + i, referenceSample(CDF_TABLE_640, (short) i), s[i]);
    }
  }
}
