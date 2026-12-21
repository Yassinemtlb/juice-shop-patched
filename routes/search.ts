/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * FICHIER CORRIGE - Audit OWASP Juice Shop
 * Correctif applique : Finding 2 (SQL Injection UNION-based) - requete parametree
 */

import { type Request, type Response, type NextFunction } from "express";

import * as utils from "../lib/utils";
import * as models from "../models/index";

class ErrorWithParent extends Error {
  parent: Error | undefined;
}

export function searchProducts() {
  return (req: Request, res: Response, next: NextFunction) => {
    let criteria: any = req.query.q === "undefined" ? "" : (req.query.q ?? "");
    criteria = criteria.length <= 200 ? criteria : criteria.substring(0, 200);
    // --- CORRECTIF Finding 2 : requete parametree (plus de concatenation) ---
    models.sequelize
      .query(
        `SELECT * FROM Products
   WHERE (
     name LIKE :criteria
     OR description LIKE :criteria
   )
   AND deletedAt IS NULL
   ORDER BY name`,
        {
          replacements: {
            criteria: `%${criteria}%`,
          },
        },
      )
      // --- FIN CORRECTIF ---
      .then(([products]: any) => {
        for (let i = 0; i < products.length; i++) {
          products[i].name = req.__(products[i].name);
          products[i].description = req.__(products[i].description);
          if (typeof products[i].alternateImages === "string") {
            products[i].alternateImages = JSON.parse(
              products[i].alternateImages,
            );
          }
        }
        res.json(utils.queryResultToJson(products));
      })
      .catch((error: ErrorWithParent) => {
        next(error.parent);
      });
  };
}
