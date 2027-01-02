/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.unittest.TesterLogValidationFilter;
import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;
import org.apache.tomcat.util.net.openssl.ciphers.Cipher;
import org.apache.tomcat.util.res.StringManager;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testClientHelloInTwoRecords() throws IOException {
        // Wherever the client hello is split, including within the size of the client hello
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        for (int i = 1; i < handshake.length; i++) {
            byte[] first = record(Arrays.copyOfRange(handshake, 0, i));
            byte[] second = record(Arrays.copyOfRange(handshake, i, handshake.length));
            byte[] both = concat(first, second);
            doTestSplitClientHello("Split at [" + i + "]", both);

            // Any part of the second record may not have been received yet
            for (int received = first.length; received < both.length; received++) {
                String message = "Split at [" + i + "], received [" + received + "]";
                ByteBuffer testInput = ByteBuffer.allocate(1024);
                testInput.put(both, 0, received);
                Assert.assertEquals(message, ExtractorResult.NEED_READ,
                        new TLSClientHelloExtractor(testInput).getResult());

                // The same but there is no room in the buffer to read the rest
                testInput = ByteBuffer.allocate(received);
                testInput.put(both, 0, received);
                Assert.assertEquals(message, ExtractorResult.UNDERFLOW,
                        new TLSClientHelloExtractor(testInput).getResult());
            }
        }
    }


    @Test
    public void testClientHelloInManyRecords() throws IOException {
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        for (int size = 1; size < handshake.length; size++) {
            byte[] data = new byte[0];
            for (int i = 0; i < handshake.length; i += size) {
                data = concat(data, record(Arrays.copyOfRange(handshake, i, Math.min(i + size, handshake.length))));
            }
            doTestSplitClientHello("Records of [" + size + "]", data);
        }
    }


    @Test
    public void testClientHelloLargerThan64k() throws IOException {
        // 30000 cipher suites and a padding extension of 40000 bytes
        ByteBuffer body = ByteBuffer.allocate(110000);
        body.putShort((short) 0x0303).put(new byte[32]).put((byte) 0);
        body.putShort((short) 60000);
        for (int i = 0; i < 30000; i++) {
            body.putShort((short) 0x1301);
        }
        body.put((byte) 1).put((byte) 0);
        body.putShort((short) (SNI_GOOD_EXAMPLE.length + 4 + 40000));
        body.put(SNI_GOOD_EXAMPLE);
        body.putShort((short) 21).putShort((short) 40000).put(new byte[40000]);
        body.flip();
        // All three bytes of the size are used and the lower two are 128 or more
        int size = body.remaining();
        Assert.assertEquals(0x0186E2, size);

        ByteBuffer handshake = ByteBuffer.allocate(4 + size);
        handshake.put((byte) 1).put((byte) (size >> 16)).put((byte) (size >> 8)).put((byte) size).put(body);
        handshake.flip();

        // Records of the largest size
        ByteBuffer testInput = ByteBuffer.allocate(120000);
        while (handshake.hasRemaining()) {
            byte[] data = new byte[Math.min(16384, handshake.remaining())];
            handshake.get(data);
            testInput.put((byte) 22).put((byte) 3).put((byte) 3).putShort((short) data.length).put(data);
        }
        int position = testInput.position();

        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(testInput);
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("good.example", extractor.getSNIValue());
        Assert.assertEquals(Collections.nCopies(30000, "TLS_AES_128_GCM_SHA256"),
                extractor.getClientRequestedCipherNames());
        Assert.assertEquals(position, testInput.position());
    }


    @Test
    public void testClientHelloInTwoRecordsWithMessageAfter() throws IOException {
        // The second record contains the end of the client hello and the start of another message
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        byte[] first = record(Arrays.copyOfRange(handshake, 0, 50));
        byte[] second = record(concat(Arrays.copyOfRange(handshake, 50, handshake.length), new byte[] { 16, 0, 0, 2 }));
        doTestSplitClientHello("Message after", concat(first, second));
    }


    @Test
    public void testClientHelloInTwoRecordsWithEmptyRecordBetween() throws IOException {
        // Not permitted by RFC 8446. Some TLS implementations reject it and some do not. It has no content to add.
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        byte[] first = record(Arrays.copyOfRange(handshake, 0, 50));
        byte[] second = record(Arrays.copyOfRange(handshake, 50, handshake.length));
        doTestSplitClientHello("Empty record", concat(first, record(new byte[0]), second));
    }


    @Test
    public void testClientHelloInTwoRecordsDirectBuffer() throws IOException {
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        ByteBuffer testInput = ByteBuffer.allocateDirect(1024);
        testInput.put(record(Arrays.copyOfRange(handshake, 0, 50)));
        testInput.put(record(Arrays.copyOfRange(handshake, 50, handshake.length)));
        Assert.assertEquals("good.example", new TLSClientHelloExtractor(testInput).getSNIValue());
    }


    @Test(expected = IOException.class)
    public void testClientHelloInTwoRecordsMalformed() throws IOException {
        // The size of the extensions is greater than the size of the client hello
        byte[] handshake = handshake(CLIENT_HELLO_START, new byte[] { 0, 8, 0x12, 0x34, 0, 0 });
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        testInput.put(record(Arrays.copyOfRange(handshake, 0, 20)));
        testInput.put(record(Arrays.copyOfRange(handshake, 20, handshake.length)));
        // More data that the extensions must not be allowed to read
        testInput.put(record(new byte[8]));
        @SuppressWarnings("unused")
        TLSClientHelloExtractor unused = new TLSClientHelloExtractor(testInput);
    }


    @Test
    public void testClientHelloInterrupted() throws IOException {
        // A record of another type is not permitted between the records of a client hello
        byte[] handshake = handshake(CLIENT_HELLO_START, vector16(SNI_GOOD_EXAMPLE));
        byte[] first = record(Arrays.copyOfRange(handshake, 0, 50));
        byte[] alert = new byte[] { 21, 3, 3, 0, 2, 1, 90 };
        byte[] second = record(Arrays.copyOfRange(handshake, 50, handshake.length));

        String loggerName = TLSClientHelloExtractor.class.getName();
        // Hold a reference so the level is not lost when the logger is garbage collected
        Logger logger = Logger.getLogger(loggerName);
        Level level = logger.getLevel();
        try {
            for (Level l : new Level[] { Level.INFO, Level.FINE }) {
                logger.setLevel(l);
                TesterLogValidationFilter filter = TesterLogValidationFilter.add(Level.FINE,
                        sm.getString("sniExtractor.clientHelloInterrupted", "21"), null, loggerName);
                assertNotPresent(concat(first, alert, second));
                Assert.assertEquals(l == Level.FINE ? 1 : 0, filter.getMessageCount());
            }
        } finally {
            logger.setFilter(null);
            logger.setLevel(level);
        }
    }


    private void doTestSplitClientHello(String message, byte[] data) throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        testInput.put(data);
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(testInput);
        Assert.assertEquals(message, ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals(message, "good.example", extractor.getSNIValue());
        Assert.assertEquals(message, Collections.singletonList("TLS_AES_128_GCM_SHA256"),
                extractor.getClientRequestedCipherNames());
        Assert.assertEquals(message, Collections.singletonList(Constants.SSL_PROTO_TLSv1_2),
                extractor.getClientRequestedProtocols());

        // The buffer is passed to the TLS implementation so it must be unchanged
        Assert.assertEquals(message, data.length, testInput.position());
        Assert.assertEquals(message, testInput.capacity(), testInput.limit());
        byte[] content = new byte[data.length];
        testInput.flip().get(content);
        Assert.assertArrayEquals(message, data, content);
    }


    @Test
    public void testNoExtensionsWithRecordAfter() throws IOException {
        // The record that follows the client hello must not be read as the extensions
        doTestNoExtensions(concat(record(handshake(CLIENT_HELLO_START)), new byte[] { 20, 3, 3, 0, 1, 1 }));
    }


    @Test
    public void testNoExtensionsWithHandshakeMessageAfter() throws IOException {
        // The same but for a message that follows the client hello in the same record
        doTestNoExtensions(record(concat(handshake(CLIENT_HELLO_START), new byte[] { 16, 0, 0, 2, 0, 0 })));
    }


    private void doTestNoExtensions(byte[] data) throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        testInput.put(data);
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(testInput);
        Assert.assertEquals(ExtractorResult.NOT_PRESENT, extractor.getResult());
        Assert.assertEquals(Collections.singletonList(Cipher.TLS_AES_128_GCM_SHA256),
                extractor.getClientRequestedCiphers());
    }


    @Test(expected = IOException.class)
    public void testContentLongerThanClientHello() throws IOException {
        // The declared size ends in the middle of the cipher suites. The rest is in the record but not in the message.
        byte[] handshake = handshake(CLIENT_HELLO_START);
        handshake[3] = 38;
        doTestNoExtensions(record(handshake));
    }


    private static final StringManager sm = StringManager.getManager(TLSClientHelloExtractor.class);

    private static final byte[] SNI_GOOD_EXAMPLE = extension(0, vector16(serverName(0, "good.example")));


    /*
     * The getters that depend on the content of the client hello must not be used unless the client hello was read.
     * The SNI host name additionally requires that the extensions were read.
     */
    private static void assertTooEarly(TLSClientHelloExtractor extractor, boolean all) {
        List<Function<TLSClientHelloExtractor,Object>> getters = new ArrayList<>();
        getters.add(TLSClientHelloExtractor::getSNIValue);
        if (all) {
            getters.add(TLSClientHelloExtractor::getClientRequestedCiphers);
            getters.add(TLSClientHelloExtractor::getClientRequestedCipherNames);
            getters.add(TLSClientHelloExtractor::getClientRequestedApplicationProtocols);
            getters.add(TLSClientHelloExtractor::getClientRequestedProtocols);
        }
        for (int i = 0; i < getters.size(); i++) {
            try {
                getters.get(i).apply(extractor);
                Assert.fail("Getter [" + i + "] did not throw an exception");
            } catch (IllegalStateException ise) {
                Assert.assertEquals(sm.getString("sniExtractor.tooEarly"), ise.getMessage());
            }
        }
    }


    /*
     * Data that is not a client hello is passed to the TLS implementation unchanged. Nothing was extracted from it.
     */
    private static void assertNotPresent(byte[] data) throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        testInput.put(data);
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(testInput);

        Assert.assertEquals(ExtractorResult.NOT_PRESENT, extractor.getResult());
        assertTooEarly(extractor, false);
        Assert.assertTrue(extractor.getClientRequestedCiphers().isEmpty());
        Assert.assertTrue(extractor.getClientRequestedCipherNames().isEmpty());
        Assert.assertTrue(extractor.getClientRequestedApplicationProtocols().isEmpty());
        Assert.assertTrue(extractor.getClientRequestedProtocols().isEmpty());
    }


    // Everything before the extensions: TLS 1.2, random, no session ID, one cipher suite and no compression
    private static final byte[] CLIENT_HELLO_START = concat(new byte[] { 3, 3 }, new byte[32], new byte[] { 0 },
            vector16(new byte[] { 0x13, 0x01 }), new byte[] { 1, 0 });


    /*
     * A client hello message that contains the given parts.
     */
    private static byte[] handshake(byte[]... parts) {
        byte[] body = concat(parts);
        return concat(new byte[] { 1, 0, (byte) (body.length >> 8), (byte) body.length }, body);
    }


    /*
     * A handshake record that contains the given data.
     */
    private static byte[] record(byte[] data) {
        return concat(new byte[] { 22, 3, 1 }, vector16(data));
    }


    private static byte[] serverName(int type, String name) {
        return concat(new byte[] { (byte) type }, vector16(name.getBytes(StandardCharsets.US_ASCII)));
    }


    private static byte[] extension(int type, byte[] data) {
        return concat(new byte[] { (byte) (type >> 8), (byte) type }, vector16(data));
    }


    private static byte[] vector16(byte[] data) {
        return concat(new byte[] { (byte) (data.length >> 8), (byte) data.length }, data);
    }


    private static byte[] concat(byte[]... parts) {
        ByteBuffer bb = ByteBuffer.allocate(1024);
        for (byte[] part : parts) {
            bb.put(part);
        }
        byte[] result = new byte[bb.position()];
        bb.flip();
        bb.get(result);
        return result;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}
