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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectMapper.DefaultTyping;
import com.fasterxml.jackson.databind.exc.InvalidTypeIdException;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

/**
 * {@code BasicPolymorphicTypeValidator.allowIfSubTypeIsArray()} of the bundled jackson-databind
 * must not approve arrays whose component type would itself be denied by the configured sub-class
 * allow-list (CVE-2026-54513, jackson-databind#5981).
 */
public class BasicPTVArrayComponentBypassTest {
  /**
   * Records every constructor invocation; lets the tests prove that an un-allow-listed type is not
   * actually instantiated.
   */
  static final List<String> INSTANTIATIONS = new ArrayList<>();

  /**
   * Stand-in "unsafe" type. Completely benign in itself -- only side effect is recording its own
   * instantiation. {@code final} so default typing emits no per-element type id, which is the
   * configuration the bypass exploited.
   */
  static final class FakeGadget {
    public String cmd;

    public FakeGadget() {
      INSTANTIATIONS.add(FakeGadget.class.getName());
    }
  }

  /**
   * Type that IS in the allow-list, used to verify the positive path through the unwrap-then-match
   * fall-through.
   */
  static final class SafePayload {
    public int data;

    public SafePayload() {}
  }

  static final class ObjectWrapper {
    public Object value;

    protected ObjectWrapper() {}
  }

  // With the validator engaged, a direct FakeGadget value must be denied AND the same FakeGadget
  // wrapped as FakeGadget[] must also be denied -- the element type must not bypass the
  // allow-list just because it is wrapped in an array.
  @Test
  public void directGadgetAndGadgetArrayBothDenied() throws Exception {
    final ObjectMapper mapper = mapperWithSafePayloadAndArrays();

    // (a) Direct FakeGadget: denied. Sanity check that the validator is actually engaged with
    // this configuration.
    final String classId = FakeGadget.class.getName();
    final String directJson = "{\"value\":[\"" + classId + "\",{\"cmd\":\"x\"}]}";
    INSTANTIATIONS.clear();
    InvalidTypeIdException directDenied =
        Assert.assertThrows(
            "Direct FakeGadget must be denied (no array, no SafePayload match)",
            InvalidTypeIdException.class,
            () -> mapper.readValue(directJson, ObjectWrapper.class));
    verifyException(directDenied, classId);
    Assert.assertEquals(
        "FakeGadget must not be instantiated when its bare class is denied; observed="
            + INSTANTIATIONS,
        0,
        INSTANTIATIONS.size());

    // (b) FakeGadget wrapped as FakeGadget[]: pre-fix this slipped through, because the array
    // matcher approved every array regardless of element type. Post-fix the validator unwraps
    // the array and runs the innermost element type through the same allow-list, which denies
    // FakeGadget.
    final String arrayId = "[L" + classId + ";";
    final String arrayJson = "{\"value\":[\"" + arrayId + "\",[{\"cmd\":\"x\"}]]}";
    INSTANTIATIONS.clear();
    InvalidTypeIdException arrayDenied =
        Assert.assertThrows(
            "FakeGadget[] must be denied because FakeGadget is not allow-listed",
            InvalidTypeIdException.class,
            () -> mapper.readValue(arrayJson, ObjectWrapper.class));
    verifyException(arrayDenied, arrayId);
    Assert.assertEquals(
        "FakeGadget must not be instantiated when its array form is denied; observed="
            + INSTANTIATIONS,
        0,
        INSTANTIATIONS.size());
  }

  // The unwrap must recurse for nested arrays so that FakeGadget[][] is denied for the same
  // reason FakeGadget[] is denied -- the innermost element is what matters.
  @Test
  public void nestedGadgetArrayAlsoDenied() throws Exception {
    final ObjectMapper mapper = mapperWithSafePayloadAndArrays();

    final String classId = FakeGadget.class.getName();
    final String nestedArrayId = "[[L" + classId + ";";
    // FakeGadget[][] with a single inner FakeGadget[] containing one FakeGadget.
    final String json = "{\"value\":[\"" + nestedArrayId + "\"," + "[[{\"cmd\":\"x\"}]]]}";
    INSTANTIATIONS.clear();
    InvalidTypeIdException denied =
        Assert.assertThrows(
            "FakeGadget[][] must be denied: innermost element FakeGadget is not allow-listed",
            InvalidTypeIdException.class,
            () -> mapper.readValue(json, ObjectWrapper.class));
    verifyException(denied, nestedArrayId);
    Assert.assertEquals(
        "FakeGadget must not be instantiated when its nested-array form is denied; observed="
            + INSTANTIATIONS,
        0,
        INSTANTIATIONS.size());
  }

  // Positive path: SafePayload[] is approved because the validator unwraps to SafePayload and the
  // existing allow-list matcher matches it.
  @Test
  public void allowListedConcreteComponentArrayAccepted() throws Exception {
    ObjectMapper mapper = mapperWithSafePayloadAndArrays();

    final String arrayId = "[L" + SafePayload.class.getName() + ";";
    final String json = "{\"value\":[\"" + arrayId + "\",[{\"data\":42}]]}";

    ObjectWrapper out = mapper.readValue(json, ObjectWrapper.class);
    Assert.assertNotNull(out);
    Assert.assertNotNull(out.value);
    Assert.assertEquals(SafePayload[].class, out.value.getClass());
    SafePayload[] arr = (SafePayload[]) out.value;
    Assert.assertEquals(1, arr.length);
    Assert.assertEquals(42, arr[0].data);
  }

  // Primitive-element arrays are accepted without an allow-list entry for {@code int}; primitive
  // arrays cannot carry gadget chains.
  @Test
  public void primitiveComponentArrayAccepted() throws Exception {
    ObjectMapper mapper = mapperWithSafePayloadAndArrays();

    // JVM internal name for int[] is "[I"
    final String json = "{\"value\":[\"[I\",[1,2,3]]}";
    ObjectWrapper out = mapper.readValue(json, ObjectWrapper.class);
    Assert.assertNotNull(out);
    Assert.assertEquals(int[].class, out.value.getClass());
    Assert.assertArrayEquals(new int[] {1, 2, 3}, (int[]) out.value);
  }

  private ObjectMapper mapperWithSafePayloadAndArrays() {
    PolymorphicTypeValidator ptv =
        BasicPolymorphicTypeValidator.builder()
            .allowIfSubType(SafePayload.class)
            .allowIfSubTypeIsArray()
            .build();
    return JsonMapper.builder().activateDefaultTyping(ptv, DefaultTyping.NON_FINAL).build();
  }

  private static void verifyException(Throwable e, String match) {
    String message = e.getMessage();
    Assert.assertTrue(
        "Expected an exception with substring \"" + match + "\": got \"" + message + "\"",
        message != null && message.contains(match));
  }
}
