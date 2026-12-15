<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Migration;

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

class TwoFactorSchemaMigration extends Migration
{
    public function up(): void
    {
        if (!Schema::hasTable('ojsone_2fa_accounts')) {
            Schema::create('ojsone_2fa_accounts', function (Blueprint $table) {
                $table->bigInteger('user_id')->primary();
                $table->text('secret_encrypted');
                $table->unsignedBigInteger('last_step')->default(0);
                $table->text('backup_codes');
                $table->dateTime('backup_generated_at');
                $table->unsignedSmallInteger('failed_attempts')->default(0);
                $table->dateTime('locked_until')->nullable();
                $table->dateTime('confirmed_at');
                $table->dateTime('last_verified_at')->nullable();
                $table->foreign('user_id', 'ojsone_2fa_accounts_user')->references('user_id')->on('users')->onDelete('cascade');
            });
        }

        if (!Schema::hasTable('ojsone_2fa_trusted_browsers')) {
            Schema::create('ojsone_2fa_trusted_browsers', function (Blueprint $table) {
                $table->bigIncrements('browser_id');
                $table->bigInteger('user_id');
                $table->char('token_hash', 64);
                $table->string('label', 255)->default('');
                $table->dateTime('created_at');
                $table->dateTime('last_used_at')->nullable();
                $table->dateTime('expires_at');
                $table->foreign('user_id', 'ojsone_2fa_browsers_user')->references('user_id')->on('users')->onDelete('cascade');
                $table->unique('token_hash', 'ojsone_2fa_browsers_token');
                $table->index(['user_id', 'expires_at'], 'ojsone_2fa_browsers_user_expiry');
            });
        }

        if (!Schema::hasTable('ojsone_2fa_events')) {
            Schema::create('ojsone_2fa_events', function (Blueprint $table) {
                $table->bigIncrements('event_id');
                $table->bigInteger('user_id');
                $table->bigInteger('actor_id')->nullable();
                $table->string('event', 32);
                $table->string('ip_address', 45)->default('');
                $table->dateTime('created_at');
                $table->foreign('user_id', 'ojsone_2fa_events_user')->references('user_id')->on('users')->onDelete('cascade');
                $table->index(['user_id', 'created_at'], 'ojsone_2fa_events_user_date');
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('ojsone_2fa_events');
        Schema::dropIfExists('ojsone_2fa_trusted_browsers');
        Schema::dropIfExists('ojsone_2fa_accounts');
    }
}
