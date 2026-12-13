package com.hooktrace.common.exception;

/**
 * Indicates that a requested domain resource does not exist
 * or is not available to the current operation.
 */
public class ResourceNotFoundException extends RuntimeException {

    public ResourceNotFoundException(String message) {
        super(message);
    }
}
