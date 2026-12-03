<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Exception;

/**
 * Thrown when a session asks for more refresh challenges than the firewall's challenge limiter
 * allows.
 */
final class TooManyChallengesException extends DbscException
{
    /**
     * Unix time from which the session may ask for a challenge again.
     */
    public int $retryAfter = 0;

    public static function retryAfter(int $timestamp): self
    {
        $exception = new self('Too many refresh challenges were requested for this session.');
        $exception->retryAfter = $timestamp;

        return $exception;
    }
}
