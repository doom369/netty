/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.microbench.buffer;

import io.netty.buffer.AdaptiveByteBufAllocator;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.buffer.PooledByteBufAllocator;
import io.netty.microbench.util.AbstractMicrobenchmark;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Setup;

import java.nio.ByteBuffer;

/**
 * Allocates a direct buffer, asks for its internal NIO buffer and releases it, as a transport or the
 * {@code SslHandler} does with every buffer it reads into. Run with {@code -prof gc} to see the allocations per
 * buffer.
 */
public class AdaptiveByteBufInternalNioBufferBenchmark extends AbstractMicrobenchmark {

    public enum Allocator {
        ADAPTIVE,
        POOLED
    }

    @Param({
            "64",
            "1024",
            "16384",
    })
    private int size;

    @Param
    private Allocator allocator;

    private ByteBufAllocator alloc;

    @Setup
    public void setup() {
        alloc = allocator == Allocator.ADAPTIVE ? new AdaptiveByteBufAllocator() : PooledByteBufAllocator.DEFAULT;
    }

    @Benchmark
    public ByteBuffer allocateAndGetInternalNioBuffer() {
        ByteBuf buf = alloc.directBuffer(size);
        try {
            return buf.internalNioBuffer(0, size);
        } finally {
            buf.release();
        }
    }
}
