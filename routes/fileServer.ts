/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'

export function servePublicFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (!file.includes('/')) {
      verify(file, res, next)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }

  function verify (file: string, res: Response, next: NextFunction) {
    const cleanFile = security.cutOffPoisonNullByte(file)

    if (cleanFile.includes('/') || cleanFile.includes('\\') || cleanFile.includes('..')) {
      res.status(403)
      next(new Error('Directory traversal or invalid characters detected!'))
      return
    }

    const allowedFiles = [
      'incident-support.kdbx',
      'eastere.gg',
      'package.json.bak',
      'coupons_2013.md.bak',
      'suspicious_errors.yml',
      'encrypt.pyc'
    ]

    const isAllowedExtension = endsWithAllowlistedFileType(cleanFile)
    const isExplicitlyAllowed = allowedFiles.includes(cleanFile.toLowerCase())

    if (cleanFile && (isAllowedExtension || isExplicitlyAllowed)) {
      const resolvedPath = path.resolve('ftp/', cleanFile)
      const ftpPath = path.resolve('ftp/') + path.sep

      if (!resolvedPath.startsWith(ftpPath) && resolvedPath !== path.resolve('ftp/')) {
        res.status(403)
        next(new Error('Directory traversal detected!'))
        return
      }

      challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return cleanFile.toLowerCase() === 'acquisitions.md' })
      verifySuccessfulPoisonNullByteExploit(cleanFile)

      res.sendFile(resolvedPath)
    } else {
      res.status(403)
      next(new Error('Only .md and .pdf files are allowed!'))
    }
  }

  function verifySuccessfulPoisonNullByteExploit (file: string) {
    challengeUtils.solveIf(challenges.easterEggLevelOneChallenge, () => { return file.toLowerCase() === 'eastere.gg' })
    challengeUtils.solveIf(challenges.forgottenDevBackupChallenge, () => { return file.toLowerCase() === 'package.json.bak' })
    challengeUtils.solveIf(challenges.forgottenBackupChallenge, () => { return file.toLowerCase() === 'coupons_2013.md.bak' })
    challengeUtils.solveIf(challenges.misplacedSignatureFileChallenge, () => { return file.toLowerCase() === 'suspicious_errors.yml' })

    challengeUtils.solveIf(challenges.nullByteChallenge, () => {
      return challenges.easterEggLevelOneChallenge.solved || challenges.forgottenDevBackupChallenge.solved || challenges.forgottenBackupChallenge.solved ||
        challenges.misplacedSignatureFileChallenge.solved || file.toLowerCase() === 'encrypt.pyc'
    })
  }

  function endsWithAllowlistedFileType (param: string) {
    return utils.endsWith(param, '.md') || utils.endsWith(param, '.pdf')
  }
}
