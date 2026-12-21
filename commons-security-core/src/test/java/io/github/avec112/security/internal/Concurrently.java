package io.github.avec112.security.internal;

import java.nio.file.FileAlreadyExistsException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Starts the same action in several threads at the same moment, to find races. */
public final class Concurrently {

    public static final int THREADS = 8;

    public interface Action {
        void run() throws Exception;
    }

    private Concurrently() {}

    /**
     * @return how many of the threads succeeded. {@link FileAlreadyExistsException} is not a success, and other exceptions
     *     are thrown
     */
    public static int successes(Action action) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(THREADS);
        try {
            CyclicBarrier start = new CyclicBarrier(THREADS);
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < THREADS; i++) {
                results.add(executor.submit(() -> {
                    start.await();
                    try {
                        action.run();
                        return 1;
                    } catch (FileAlreadyExistsException e) {
                        return 0;
                    }
                }));
            }
            int successes = 0;
            for (Future<Integer> result : results) {
                successes += result.get();
            }
            return successes;
        } finally {
            executor.shutdownNow();
        }
    }
}
